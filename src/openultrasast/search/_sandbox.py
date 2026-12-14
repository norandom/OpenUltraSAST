"""Local CLI lane using the existing sandbox job/result contract.

Bubblewrap is required, never emulated with chmod. Each process sees only the
immutable runtime, declared inputs, and its own scratch. No host /proc or home.
The seccomp filter denies sockets for artefacts and builds, even on hosts where
creating a network namespace is unavailable. SSRF apps join the oracle's private
loopback namespace. This is a Linux lane; other hosts fail closed.
"""

from __future__ import annotations

import math
import os
import platform
import resource
import signal
import stat
import struct
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from ..sandbox import SandboxJob, SandboxResult

ARTEFACT_UID = 10001
ARTEFACT_GID = 10001
_SYSTEM_MOUNTS = tuple(Path(path) for path in ("/usr", "/lib", "/lib64", "/bin"))


def isolation_mode() -> str:
    """Root containers need no user namespace; ordinary host callers retain it."""
    return "root-no-userns" if os.geteuid() == 0 else "userns"


def drop_privileges() -> list[str]:
    return [
        "/usr/bin/setpriv",
        f"--reuid={ARTEFACT_UID}",
        f"--regid={ARTEFACT_GID}",
        "--clear-groups",
        "--no-new-privs",
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--",
    ]


def capability_args() -> list[str]:
    # Retain only what the trusted setpriv trampoline needs, then erase the
    # bounding/inheritable/ambient sets before executing any untrusted code.
    args = ["--cap-drop", "ALL"]
    if isolation_mode() == "root-no-userns":
        for capability in ("CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"):
            args += ["--cap-add", capability]
    return args


def writable_directory(path: Path) -> None:
    if isolation_mode() == "root-no-userns":
        os.chown(path, ARTEFACT_UID, ARTEFACT_GID, follow_symlinks=False)


class IsolationUnavailable(RuntimeError):
    """The isolation instrument failed, so no product outcome can be recorded."""


def _is_covered(path: Path, roots: tuple[Path, ...]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def _trace_path(path: Path, *, max_links: int = 32) -> tuple[Path, tuple[Path, ...]]:
    pending = list(path.parts[1:])
    resolved = Path("/")
    links: list[Path] = []
    seen: set[Path] = set()
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            resolved = resolved.parent
            continue
        candidate = resolved / part
        try:
            metadata = os.lstat(candidate)
        except OSError as exc:
            raise IsolationUnavailable(f"Python executable chain is missing or unreadable: {candidate}") from exc
        if stat.S_ISLNK(metadata.st_mode):
            if candidate in seen or len(links) >= max_links:
                raise IsolationUnavailable(f"Python executable symlink loop: {candidate}")
            seen.add(candidate)
            links.append(candidate)
            target = Path(os.readlink(candidate))
            resolved = Path("/") if target.is_absolute() else candidate.parent
            pending = list(target.parts[1:] if target.is_absolute() else target.parts) + pending
        else:
            resolved = candidate
    return resolved, tuple(links)


def _identity(metadata: os.stat_result) -> tuple[int, int]:
    return metadata.st_dev, metadata.st_ino


def _require_identity(path: Path, descriptor: int, label: str) -> None:
    try:
        current = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise IsolationUnavailable(f"{label} changed during validation") from exc
    if _identity(current) != _identity(os.fstat(descriptor)):
        raise IsolationUnavailable(f"{label} changed during validation")


def _runtime_alias_target(executable: Path, prefix: Path, base_prefix: Path, base_descriptor: int) -> Path | None:
    if not all(path.is_absolute() for path in (executable, prefix, base_prefix)):
        raise IsolationUnavailable("Python runtime paths must be absolute")
    executable = Path(os.path.normpath(executable))
    prefix = Path(os.path.normpath(prefix))
    base_prefix = Path(os.path.normpath(base_prefix))
    _require_identity(base_prefix, base_descriptor, "Python base prefix")
    try:
        prefix_metadata = os.stat(prefix, follow_symlinks=False)
    except OSError as exc:
        raise IsolationUnavailable(f"Python prefix is missing or unreadable: {prefix}") from exc
    if not stat.S_ISDIR(prefix_metadata.st_mode):
        raise IsolationUnavailable(f"Python prefix is not a directory: {prefix}")
    final, links = _trace_path(executable)
    metadata = os.stat(final, follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111:
        raise IsolationUnavailable(f"Python executable is not an executable regular file: {final}")
    roots = (prefix, base_prefix, *_SYSTEM_MOUNTS)
    if not _is_covered(executable, roots) or not _is_covered(final, roots):
        raise IsolationUnavailable(f"Python executable resolves outside trusted mounts: {final}")
    if final.is_relative_to(base_prefix):
        relative = final.relative_to(base_prefix)
        if _identity(metadata) != _identity(os.stat(relative, dir_fd=base_descriptor, follow_symlinks=True)):
            raise IsolationUnavailable("Python executable changed during validation")
    aliases = [link for link in links if not _is_covered(link, roots)]
    alias = aliases[0] if aliases else None
    if alias is not None:
        alias_metadata = os.stat(alias, follow_symlinks=True)
        if not stat.S_ISDIR(alias_metadata.st_mode) or _identity(alias_metadata) != _identity(os.fstat(base_descriptor)):
            raise IsolationUnavailable(f"Python runtime alias changed during validation: {alias}")
    _require_identity(base_prefix, base_descriptor, "Python base prefix")
    return alias


@contextmanager
def _python_runtime_mount(
    executable: Path | None = None, prefix: Path | None = None, base_prefix: Path | None = None
) -> Iterator[tuple[int, tuple[Path, ...]]]:
    executable = executable or Path(sys.executable)
    prefix = prefix or Path(sys.prefix)
    base_prefix = base_prefix or Path(sys.base_prefix)
    flags = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(base_prefix, flags)
    except OSError as exc:
        raise IsolationUnavailable(f"Python base prefix is missing, linked, or unreadable: {base_prefix}") from exc
    try:
        alias = _runtime_alias_target(executable, prefix, base_prefix, descriptor)
        destinations = (() if _is_covered(base_prefix, _SYSTEM_MOUNTS) else (base_prefix,)) + (() if alias is None else (alias,))
        yield descriptor, tuple(dict.fromkeys(destinations))
    finally:
        os.close(descriptor)


def _python_runtime_alias(executable: Path, prefix: Path, base_prefix: Path) -> tuple[Path, Path] | None:
    """Expose the validated alias plan for host-layout regression tests."""
    with _python_runtime_mount(executable, prefix, base_prefix) as (_descriptor, destinations):
        aliases = [target for target in destinations if target != base_prefix]
        return (base_prefix, aliases[0]) if aliases else None


def isolation_check(*, timeout_seconds: float = 5) -> None:
    """Prove a trivial job can read its input through the real sandbox path."""
    try:
        with tempfile.TemporaryDirectory(prefix="isolation-check-") as directory:
            root = Path(directory)
            if isolation_mode() == "root-no-userns":
                root.chmod(0o755)
            (root / "probe").write_text("isolation-ready\n")
            scratch = root / "scratch"
            scratch.mkdir()
            job = SandboxJob("", ("/bin/cat", "/workspace/probe"), root, {}, max(1, math.ceil(timeout_seconds)), 256, 128)
            result = run(job, scratch=scratch, wall_timeout_seconds=timeout_seconds)
    except (OSError, subprocess.SubprocessError) as exc:
        raise IsolationUnavailable(f"sandbox isolation preflight could not start: {exc}") from exc
    if result.exit_code or result.timed_out or result.stdout != "isolation-ready\n":
        raise IsolationUnavailable(
            f"sandbox isolation preflight failed (exit={result.exit_code}, timeout={result.timed_out}): {result.stderr}"
        )


def _filter(network: bool) -> bytes:
    # Audit architecture check also excludes x32 syscall-number bypasses.
    if platform.machine() == "x86_64":
        arch, forbidden = 0xC000003E, [101, 165, 166, 272, 308, 321]
        sockets = [41, 42, 43, 49, 50, 53, 288]
    elif platform.machine() == "aarch64":
        arch, forbidden = 0xC00000B7, [39, 40, 97, 117, 268, 280]
        sockets = [198, 199, 200, 201, 202, 203, 242]
    else:
        raise OSError("unsupported seccomp architecture")
    ins = [(0x20, 0, 0, 4), (0x15, 1, 0, arch), (6, 0, 0, 0x80000000), (0x20, 0, 0, 0), (0x35, 0, 1, 0x40000000), (6, 0, 0, 0x80000000)]
    for number in forbidden + ([] if network else sockets):
        ins.extend([(0x15, 0, 1, number), (6, 0, 0, 0x50001)])
    ins.append((6, 0, 0, 0x7FFF0000))
    return b"".join(struct.pack("HBBI", *i) for i in ins)


def _namespace_args(mode: str, namespace_pid: int | None, network: bool) -> list[str]:
    argv = ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts"]
    if namespace_pid is None and mode == "userns":
        argv += ["--unshare-user"]
    elif namespace_pid is not None:
        argv = [
            "/usr/bin/nsenter",
            *(["--preserve-credentials", f"--user=/proc/{namespace_pid}/ns/user"] if mode == "userns" else []),
            f"--net=/proc/{namespace_pid}/ns/net",
            "--",
            *argv,
        ]
    if network and namespace_pid is None:
        argv += ["--unshare-net"]
    return argv


def _runtime_bind_args() -> list[str]:
    args: list[str] = []
    for path in ("/usr", "/lib", "/lib64", "/bin"):
        if Path(path).exists():
            args += ["--ro-bind", path, path]
    for path in (sys.prefix,):
        if not _is_covered(Path(path), _SYSTEM_MOUNTS):
            args += ["--ro-bind", path, path]
    return args


def _scratch_args(scratch: Path, scratch_bytes: int | None, mode: str) -> list[str]:
    if scratch_bytes is None:
        writable_directory(scratch)
        return ["--bind", str(scratch), "/scratch"]
    if scratch_bytes < 1:
        raise ValueError("positive scratch limit required")
    permissions = ["--perms", "0777"] if mode == "root-no-userns" else []
    return ["--size", str(scratch_bytes), *permissions, "--tmpfs", "/scratch"]


def _base_argv(
    job: SandboxJob,
    scratch: Path,
    mounts: dict[str, Path] | None,
    env: dict[str, str] | None,
    namespace_pid: int | None,
    scratch_bytes: int | None,
    network: bool,
    writable_checkout: bool,
    runtime_targets: tuple[Path, ...],
    mode: str,
) -> list[str]:
    argv = _namespace_args(mode, namespace_pid, network)
    argv += [*capability_args(), "--clearenv", "--dev", "/dev", *_runtime_bind_args()]
    argv += ["--bind" if writable_checkout else "--ro-bind", str(job.repo_root), "/workspace"]
    argv += _scratch_args(scratch, scratch_bytes, mode)
    for mount_target, source in (mounts or {}).items():
        argv += ["--ro-bind", str(source), mount_target]
    for runtime_target in runtime_targets:
        argv += ["--dir", str(runtime_target)]
    argv += [
        "--remount-ro",
        "/",
        "--chdir",
        "/scratch",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/scratch",
        "--setenv",
        "TMPDIR",
        "/scratch",
    ]
    for key, value in (env or {}).items():
        argv += ["--setenv", key, value]
    return argv


def _limits(job: SandboxJob) -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_AS, (job.memory_mb * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (job.timeout_seconds + 1,) * 2)


def _communicate(proc: subprocess.Popen[bytes], input_text: str, timeout: float) -> bool:
    try:
        proc.communicate(input=input_text.encode(), timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        return True
    finally:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
    return False


def run(
    job: SandboxJob,
    *,
    scratch: Path,
    mounts: dict[str, Path] | None = None,
    env: dict[str, str] | None = None,
    namespace_pid: int | None = None,
    scratch_bytes: int | None = None,
    wall_timeout_seconds: float | None = None,
    input_text: str = "",
    network: bool = False,
    writable_checkout: bool = False,
) -> SandboxResult:
    """Run with bounded files, memory, processes, and time; no inherited env."""
    mode = isolation_mode()
    with (
        _python_runtime_mount() as (runtime_fd, runtime_targets),
        tempfile.TemporaryFile() as policy,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):
        argv = _base_argv(job, scratch, mounts, env, namespace_pid, scratch_bytes, network, writable_checkout, runtime_targets, mode)
        for target in runtime_targets:
            argv += ["--ro-bind", f"/proc/self/fd/{runtime_fd}", str(target)]
        policy.write(_filter(namespace_pid is not None or network))
        policy.seek(0)
        # Apply NPROC after namespace setup and any uid drop. In root mode the
        # dedicated uid shares this process budget across concurrent sandboxes.
        argv += [
            "--seccomp",
            str(policy.fileno()),
            "--",
            *(drop_privileges() if mode == "root-no-userns" else []),
            "/usr/bin/prlimit",
            f"--nproc={job.pids_limit}:{job.pids_limit}",
            "--",
            *job.command,
        ]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=out,
            stderr=err,
            pass_fds=(policy.fileno(), runtime_fd),
            start_new_session=True,
            preexec_fn=lambda: _limits(job),
            env={"PATH": "/usr/bin:/bin"},
        )
        timeout = min(job.timeout_seconds, wall_timeout_seconds) if wall_timeout_seconds is not None else job.timeout_seconds
        timed_out = _communicate(proc, input_text, timeout)
        out.seek(0)
        err.seek(0)
        return SandboxResult(
            proc.returncode, out.read(1024 * 1024).decode(errors="replace"), err.read(1024 * 1024).decode(errors="replace"), timed_out
        )

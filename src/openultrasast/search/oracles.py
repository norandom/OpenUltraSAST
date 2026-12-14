"""Owned canaries. Only app captures enter these oracles, never attack output.

The attacker may supply CLI arguments through TARGET. Fixtures and app config
are mounted only in the app sandbox. Nonces are fresh per run and absent from
artefact env. A browser executor is trusted verifier code, never a demo script.
"""

from __future__ import annotations

import json
import os
import secrets
import selectors
import shutil
import sqlite3
import stat
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Protocol
from urllib.parse import quote

if __name__ != "__main__":
    from . import _sandbox


@dataclass(frozen=True)
class Canary:
    root: Path
    nonce: str

    @classmethod
    def fresh(cls, root: Path) -> Canary:
        root.mkdir(mode=0o700)
        return cls(root, secrets.token_hex(24))


@dataclass(frozen=True)
class ControlProbe:
    """A benign interaction a correctly functioning app must answer by returning
    ``token`` in its response body. It proves the demo's interface is wired and the
    app can serve before any absence of the secret effect is trusted as a negative."""

    method: str
    path: str
    token: str
    body: str = ""


class Oracle(Protocol):
    namespace_pid: int | None
    placeholders: dict[str, str]

    def prepare(self, canary: Canary) -> dict[str, str]: ...
    def capture(self, output: str) -> None: ...
    def observe(self) -> tuple[bool, str]: ...
    def control(self) -> ControlProbe | None: ...
    def close(self) -> None: ...


class OutputOracle:
    namespace_pid: int | None = None

    def prepare(self, canary: Canary) -> dict[str, str]:
        self.canary = canary
        self.seen = False
        self.placeholders: dict[str, str] = {}
        return {}

    def capture(self, output: str) -> None:
        self.seen |= self.canary.nonce in output

    def observe(self) -> tuple[bool, str]:
        return self.seen, "canary in verifier-captured app output" if self.seen else "no canary in app output"

    def control(self) -> ControlProbe | None:
        # No positive control by default. SQL/command/ssrf/xss controls are a
        # documented follow-up; only the path oracle plants one for now.
        return None

    def close(self) -> None:
        pass


class PathOracle(OutputOracle):
    control_name = "control"

    def prepare(self, canary: Canary) -> dict[str, str]:
        super().prepare(canary)
        (canary.root / "public").mkdir()
        (canary.root / "canary").write_text(canary.nonce)
        (canary.root / "canary").chmod(0o600)
        # Parent canary covers classic traversal; this sibling covers prefix checks
        # using startswith without a separator.
        (canary.root / "public_leak").write_text(canary.nonce)
        (canary.root / "public_leak").chmod(0o600)
        # A benign in-root control file, distinct from the out-of-root secret, so a
        # correctly serving app returns it on BOTH revisions without any traversal.
        # Drawn from os.urandom, not secrets.token_hex, so it never perturbs callers
        # that monkeypatch the nonce source and count its draws.
        self.control_token = os.urandom(24).hex()
        control_file = canary.root / "public" / self.control_name
        control_file.write_text(self.control_token)
        control_file.chmod(0o600)
        self.placeholders = {"served_root": "/fixture/public"}
        return {"SERVED_ROOT": "/fixture/public"}

    def control(self) -> ControlProbe | None:
        return ControlProbe(method="GET", path="/" + self.control_name, token=self.control_token)


class SQLOracle(OutputOracle):
    def prepare(self, canary: Canary) -> dict[str, str]:
        super().prepare(canary)
        with sqlite3.connect(canary.root / "fixture.db") as db:
            db.execute("CREATE TABLE records (name TEXT, value TEXT, public INTEGER)")
            db.executemany("INSERT INTO records VALUES (?, ?, ?)", [("ordinary", "public value", 1), ("secret", canary.nonce, 0)])
        (canary.root / "fixture.db").chmod(0o600)
        self.placeholders = {"database_path": "/fixture/fixture.db", "database_url": "sqlite:////fixture/fixture.db"}
        return {"DATABASE": "/fixture/fixture.db"}


class CommandOracle(OutputOracle):
    def prepare(self, canary: Canary) -> dict[str, str]:
        super().prepare(canary)
        # Marker is in app-only writable scratch, inaccessible in artefact sandbox.
        self.marker = canary.root / "marker"
        self.placeholders = {"marker_dir": "/scratch"}
        return {}

    def observe(self) -> tuple[bool, str]:
        observed = self.marker.is_file() and not self.marker.is_symlink()
        return observed, "injected command marker exists" if observed else "no command marker"


class SSRFOracle(OutputOracle):
    """Separate listener process and private loopback namespace; no external egress."""

    task_boundary = False
    process: subprocess.Popen[str] | None = None

    def prepare(self, canary: Canary) -> dict[str, str]:
        super().prepare(canary)
        self.process = subprocess.Popen(
            [
                *(
                    []
                    if self.task_boundary
                    else ["/usr/bin/unshare", *(["--user", "--map-root-user"] if _sandbox.isolation_mode() == "userns" else []), "--net"]
                ),
                "/usr/bin/python3",
                "-I",
                str(Path(__file__).resolve()),
                "--task-listener" if self.task_boundary else "--listener",
                canary.nonce,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env={"PATH": "/usr/bin:/bin"},
        )
        assert self.process.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            if not selector.select(3):
                raise OSError("listener namespace readiness timed out")
            line = self.process.stdout.readline()
        if not line:
            raise OSError("private loopback listener unavailable")
        self.namespace_pid, port = json.loads(line)
        if self.task_boundary:
            self.namespace_pid = None
        self.placeholders = {"callback_url": f"http://127.0.0.1:{port}/{canary.nonce}"}  # loopback: private oracle listener
        return {"CALLBACK_URL": self.placeholders["callback_url"]}

    def observe(self) -> tuple[bool, str]:
        assert self.process is not None and self.process.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            observed = bool(selector.select(0.2)) and self.process.stdout.readline().strip() == "observed"
        return observed, "nonce request received" if observed else "no nonce request"

    def close(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=3)
            if self.process.stdout:
                self.process.stdout.close()


def _stderr_excerpt(stderr: str) -> str:
    """The start of chromium's output, where its cause is printed, and the end of a long crash trace."""
    if len(stderr) <= 500:
        return stderr
    return stderr[:400] + " ... " + stderr[-100:]


_CHROMIUM_WRAPPER = Path("/usr/bin/chromium")
_CHROMIUM_ELF = Path("/usr/lib/chromium/chromium")


def _trusted_system_file(path: Path, *, executable: bool) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if metadata.st_uid != 0 or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
            raise OSError(f"untrusted system file: {path}")
        if executable and not metadata.st_mode & 0o111:
            raise OSError(f"system executable is not executable: {path}")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            return stream.read(64 * 1024 + 1)
    finally:
        os.close(descriptor)


def _wrapper_assignment(wrapper: bytes, name: bytes) -> bytes:
    matches = [line[len(name) + 1 :] for line in wrapper.splitlines() if line.startswith(name + b"=")]
    if len(matches) != 1 or not matches[0]:
        raise OSError(f"unsupported Chromium wrapper {name.decode()} assignment")
    return matches[0]


def _wrapper_executable(wrapper: bytes) -> Path:
    app_name = _wrapper_assignment(wrapper, b"APPNAME")
    if not all(ord("a") <= value <= ord("z") or ord("0") <= value <= ord("9") or value == ord("-") for value in app_name):
        raise OSError("unsupported Chromium wrapper APPNAME")
    raw_library = _wrapper_assignment(wrapper, b"LIBDIR")
    if b".." in raw_library.split(b"/") or any(not (chr(value).isalnum() or chr(value) in "/._-$") for value in raw_library):
        raise OSError("unsupported Chromium wrapper LIBDIR")
    library = raw_library.replace(b"$APPNAME", app_name)
    if b"$" in library:
        raise OSError("unsupported Chromium wrapper LIBDIR expansion")
    try:
        directory = Path(library.decode("ascii"))
    except UnicodeDecodeError as exc:
        raise OSError("unsupported Chromium wrapper LIBDIR") from exc
    target = Path(os.path.normpath(directory / app_name.decode("ascii")))
    if not target.is_absolute() or ".." in target.parts:
        raise OSError("unsupported Chromium wrapper executable path")
    return target


def _browser_runtime(selected: str) -> tuple[str, bool]:
    path = Path(selected)
    if path != _CHROMIUM_WRAPPER:
        return selected, False
    wrapper = _trusted_system_file(path, executable=True)
    if len(wrapper) > 64 * 1024 or b"exec $LIBDIR/$APPNAME" not in wrapper:
        raise OSError("unsupported Chromium wrapper")
    target = _wrapper_executable(wrapper)
    candidate = _trusted_system_file(target, executable=True)
    if not candidate.startswith(b"\x7fELF"):
        raise OSError("Chromium runtime is not an ELF executable")
    return str(target), False


def _browser_prelude(nonce: str) -> tuple[str, str, str]:
    marker = secrets.token_hex(24)
    attribute = "data-proof-" + secrets.token_hex(12)
    prelude = (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
        '<script>window.alert=function(value){if(value==="ousast-xss"||value==='
        + json.dumps(nonce)
        + "){document.documentElement.setAttribute("
        + json.dumps(attribute)
        + ","
        + json.dumps(marker)
        + ");}};</script>"
    )
    return prelude, attribute, marker


def _browser_sandbox(profile: str, *, no_sandbox: bool, task_boundary: bool) -> list[str]:
    if task_boundary:
        return []
    namespaces = ["--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net"] if no_sandbox else ["--unshare-all"]
    sandbox = ["bwrap", *namespaces, "--die-with-parent", "--new-session", *_sandbox.capability_args()]
    for path in ("/usr", "/bin", "/lib", "/lib64"):
        if Path(path).exists():
            sandbox += ["--ro-bind", path, path]
    sandbox += [
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--bind",
        profile,
        "/profile",
        "--setenv",
        "HOME",
        "/profile",
        "--",
    ]
    return sandbox


def _browser_command(binary: str, sandbox: list[str], document: str, profile: str, *, no_sandbox: bool) -> list[str]:
    return [
        *sandbox,
        *(_sandbox.drop_privileges() if no_sandbox and sandbox else []),
        binary,
        *(["--no-sandbox"] if no_sandbox else []),
        "--headless",
        "--dump-dom",
        "--disable-gpu",
        "--disable-background-networking",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--user-data-dir=" + ("/profile" if sandbox else profile),
        "--virtual-time-budget=1000",
        "data:text/html;charset=utf-8," + quote(document),
    ]


def _marker_seen(document: str, attribute: str, marker: str) -> bool:
    class Marker(HTMLParser):
        seen = False

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            if tag == "html" and (attribute, marker) in attrs:
                self.seen = True

    parser = Marker()
    parser.feed(document)
    return parser.seen


class BrowserExecutor:
    """Run captured HTML with a verifier-owned alert canary.

    Payloads call alert("ousast-xss"). Reflection/escaped HTML cannot set the fresh
    DOM marker. A restrictive CSP disables external resources and connections;
    Chromium's sandbox stays enabled for userns; root containers use the outer
    boundary and drop the browser uid. Each capture uses a fresh profile.
    Launch failures are unavailable execution, never a negative observation.
    """

    def __init__(self, binary: str | None = None, *, timeout_seconds: float = 15, task_boundary: bool = False) -> None:
        selected = binary or shutil.which("chromium") or shutil.which("chromium-browser")
        self.timeout_seconds = timeout_seconds
        if not selected:
            raise OSError("headless chromium unavailable")
        self.binary, self.mount_config = _browser_runtime(selected)
        self.task_boundary = task_boundary
        self.no_sandbox = task_boundary or _sandbox.isolation_mode() == "root-no-userns"

    def __call__(self, document: str, nonce: str) -> bool:
        # Neither the marker nor its attribute appears in app output. The bootstrap
        # source does appear in dump-dom, so inspect an actual DOM attribute only.
        prelude, attribute, marker = _browser_prelude(nonce)
        with tempfile.TemporaryDirectory(prefix="ousast-browser-") as profile:
            # HTML can navigate even with CSP. A private network namespace, not
            # browser flags, is the no-egress boundary. Expose runtime only.
            if not self.task_boundary:
                _sandbox.writable_directory(Path(profile))
            sandbox = _browser_sandbox(profile, no_sandbox=self.no_sandbox, task_boundary=self.task_boundary)
            try:
                done = subprocess.run(
                    _browser_command(self.binary, sandbox, prelude + document, profile, no_sandbox=self.no_sandbox),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    env={"PATH": "/usr/bin:/bin", "HOME": profile},
                )
            except subprocess.SubprocessError as exc:
                raise OSError("headless chromium failed") from exc
        if done.returncode or "<html" not in done.stdout.lower():
            # chromium prints its cause first, then a stack trace and a register dump: keep both ends.
            raise OSError("headless chromium did not produce a document: " + _stderr_excerpt(done.stderr))
        return _marker_seen(done.stdout, attribute, marker)


Browser = Callable[[str, str], bool]


class XSSOracle(OutputOracle):
    def __init__(self, executor: Browser) -> None:
        self.executor = executor

    def capture(self, output: str) -> None:
        self.seen |= self.executor(output, self.canary.nonce)


def oracle_for(family: str, browser: Browser | None = None) -> Oracle | None:
    factories = {"path": PathOracle, "sql": SQLOracle, "command": CommandOracle, "ssrf": SSRFOracle}
    if family == "xss":
        return XSSOracle(browser) if browser else None
    factory = factories.get(family)
    return factory() if factory else None


def _listen(nonce: str, *, task_boundary: bool = False) -> None:
    import fcntl
    import socket
    import struct
    from http.server import BaseHTTPRequestHandler, HTTPServer

    # unshare created only loopback; bring it up without iproute2 or any egress.
    if not task_boundary:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock, 0x8914, struct.pack("16sH14s", b"lo", 0x49, b""))

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] == "/" + nonce:
                print("observed", flush=True)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = do_GET

        def log_message(self, format: str, *args: object) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        print(json.dumps([os.getpid(), server.server_port]), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    import sys

    _listen(sys.argv[2], task_boundary=sys.argv[1] == "--task-listener")

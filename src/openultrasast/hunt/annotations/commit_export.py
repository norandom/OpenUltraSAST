"""The export of the keyed commit, and what git says about the checkout (`engine_session`, "The closed input set").

The export of the keyed commit (`_build_root`): when the checkout is clean, its commit's regular files are
written byte for byte from git's object store (`ls-tree`, then one `cat-file --batch` stream, never `git
archive`, which applies end-of-line conversion, filters and `export-ignore`) under a new directory of
TMPDIR, and the graph is built from there, with or without a store. Symbolic links and gitlinks are no
files of the commit and are skipped; a path no checkout would write refuses the export, and a refused or
empty export fails the row as "source_unreadable" (never stored). A dirty checkout is built as it stands,
with the cache off. The asked subject is still read from the checkout (the Context reads the working tree),
and git may call a checkout clean that differs from its commit (`--assume-unchanged`, a replace ref): the
engine then answers about the commit, asked with the subject as read, and both are in the key.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
import weakref
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..producers import Context

_REVISION_KEY = "joern_cache_revision"
_CLEAN_KEY = "joern_cache_tree_clean"


def _git_bytes(root: Path, *args: str, timeout: float = 60) -> bytes | None:
    """The bytes git printed about the checkout, or None when git failed, could not be started, or did not answer
    in time. `--no-optional-locks`: asking about a checkout never rewrites its index."""
    try:
        done = subprocess.run(["git", "--no-optional-locks", "-C", str(root), *args], capture_output=True, check=False, timeout=timeout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _git_output(root: Path, *args: str) -> str | None:
    """What git printed about the checkout as UTF-8 text, or None when git gave no answer or printed bytes that are
    not UTF-8. Read as bytes and decoded here, never in the locale's encoding, so nothing raises into the run."""
    printed = _git_bytes(root, *args)
    if printed is None:
        return None
    try:
        return printed.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _git_line(root: Path, *args: str) -> str | None:
    """git's one-line answer about the checkout, or None when git gives none."""
    return (_git_output(root, *args) or "").strip() or None


def _tree_clean(root: Path, ctx: Context) -> bool:
    """Does git call the checkout its commit? Once per change; a git that cannot say is never a yes.

    A clean checkout is built from the export of its commit (`_build_root`), which the key names. A dirty
    one -- a modified tracked file or an untracked one (`git status --porcelain --untracked-files=all`) --
    is built from its working tree, which no key part names, so the cache is off for it.
    """
    if _CLEAN_KEY not in ctx.__dict__:
        status = _git_output(root, "status", "--porcelain", "--untracked-files=all")
        ctx.__dict__[_CLEAN_KEY] = status is not None and not status.strip()
    clean: bool = ctx.__dict__[_CLEAN_KEY]
    return clean


def _revision(root: Path, ctx: Context) -> str | None:
    """The commit checked out, once per change: the one the key names and the one the export writes out.

    `--no-replace-objects`, here and in the export: a replace ref makes an id name other content on one machine
    only, and the key must name the content every machine reads under that id.
    """
    if _REVISION_KEY not in ctx.__dict__:
        ctx.__dict__[_REVISION_KEY] = _git_line(root, "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}")
    revision: str | None = ctx.__dict__[_REVISION_KEY]
    return revision


# The export of the keyed commit (module docstring, "The closed input set").
_EXPORT_PREFIX = "ousast-export-"
_EXPORT_TIMEOUT = 900  # seconds: the backend's own build ceiling (`BUILD_TIMEOUT_SECONDS`)
_EXPORT_CHUNK = 1 << 20  # a blob is streamed to its file a MiB at a time, never held whole
# The modes of a regular file in a tree, and the permissions its exported file gets. Every other mode is no file of
# the commit: 120000 a symbolic link, 160000 a gitlink (another repository's commit).
_EXPORT_MODES = {b"100644": 0o644, b"100755": 0o755}


class _ExportRefused(Exception):
    """The keyed commit could not be written out for the engine: the row fails as `source_unreadable` and is never stored."""


def _export_path(path: bytes) -> bytes:
    """A tree path as it is written under the export, or a refusal for one no checkout would write."""
    parts = path.split(b"/")
    if path.startswith(b"/") or any(part in (b"", b".", b"..") or part.lower() == b".git" for part in parts):
        raise _ExportRefused(f"the commit names a path no checkout would write: {path!r}")
    return path


def _export_entries(root: Path, revision: str) -> list[tuple[int, bytes, int, bytes]]:
    """The commit's regular files as (permissions, blob id, size, path), as `git ls-tree` lists them.

    `-z` keeps each path the bytes git stores, `-l` gives each blob's size, `--full-tree` lists the whole commit
    whatever directory git runs in. Symbolic links and gitlinks are skipped.
    """
    listing = _git_bytes(root, "--no-replace-objects", "ls-tree", "-r", "-z", "-l", "--full-tree", revision, timeout=_EXPORT_TIMEOUT)
    if listing is None:
        raise _ExportRefused(f"git ls-tree could not list commit {revision}")
    entries = []
    for record in filter(None, listing.split(b"\0")):
        meta, _, path = record.partition(b"\t")
        parts = meta.split()
        if len(parts) != 4:
            raise _ExportRefused(f"git ls-tree printed an entry that is not one: {record[:120]!r}")
        mode, kind, oid, size = parts
        if kind == b"blob" and mode in _EXPORT_MODES:
            if not size.isdigit():
                raise _ExportRefused(f"git ls-tree printed no size for blob {oid.decode('ascii', 'replace')}")
            entries.append((_EXPORT_MODES[mode], oid, int(size), _export_path(path)))
    return entries


def _write_blob(stream: Any, base: bytes, permissions: int, oid: bytes, size: int, path: bytes) -> None:
    """Copy one blob from the `git cat-file --batch` stream into its new file under `base`, a chunk at a time."""
    header = stream.readline()
    if header.split() != [oid, b"blob", str(size).encode("ascii")]:
        raise _ExportRefused(f"git cat-file answered {header[:120]!r} for blob {oid.decode('ascii', 'replace')}")
    destination = os.path.join(base, path)
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, permissions)
    with os.fdopen(descriptor, "wb") as handle:
        remaining = size
        while remaining:
            chunk = stream.read(min(remaining, _EXPORT_CHUNK))
            if not chunk:
                raise _ExportRefused(f"git cat-file stopped inside blob {oid.decode('ascii', 'replace')}")
            handle.write(chunk)
            remaining -= len(chunk)
    if stream.read(1) != b"\n":
        raise _ExportRefused(f"git cat-file did not close blob {oid.decode('ascii', 'replace')}")


def _write_blobs(root: Path, target: Path, entries: Sequence[tuple[int, bytes, int, bytes]]) -> None:
    """Every listed blob from one `git cat-file --batch` stream into its file under `target`.

    The blob ids go in through an unlinked temporary file and the contents come out of one pipe, one blob after
    another, a chunk at a time: only the listing (ids, sizes, paths) is held in memory, never a blob whole. A git
    that hangs is killed at the backend's build ceiling, which reads as a stream that stopped.
    """
    with tempfile.TemporaryFile() as requests:
        requests.write(b"".join(oid + b"\n" for _, oid, _, _ in entries))
        requests.seek(0)
        process = subprocess.Popen(  # noqa: S603 -- git with fixed arguments and the commit's own blob ids
            ["git", "--no-optional-locks", "--no-replace-objects", "-C", str(root), "cat-file", "--batch"],
            stdin=requests,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    watchdog = threading.Timer(_EXPORT_TIMEOUT, process.kill)
    watchdog.start()
    try:
        base = os.fsencode(target)
        for permissions, oid, size, path in entries:
            _write_blob(process.stdout, base, permissions, oid, size, path)
    finally:
        watchdog.cancel()
        process.kill()
        if process.stdout is not None:
            process.stdout.close()
        process.wait()


def _export_commit(root: Path, revision: str) -> Path:
    """Write the commit's regular files, byte for byte as git stores them, under a new directory of TMPDIR.

    Raw blobs, never `git archive` or a checkout: those apply end-of-line conversion, filters and `export-ignore`,
    all of which the checkout's own configuration decides. A commit with no regular file, a refused path, a stream
    that stops, or a file system without room for the commit's bytes refuses the export, and nothing is left behind.
    """
    entries = _export_entries(root, revision)
    if not entries:
        raise _ExportRefused(f"commit {revision} holds no regular file")
    try:
        target = Path(tempfile.mkdtemp(prefix=_EXPORT_PREFIX))
    except OSError as error:
        raise _ExportRefused(f"no directory for the export ({type(error).__name__}: {error})") from error
    try:
        needed, free = sum(size for _, _, size, _ in entries), shutil.disk_usage(target).free
        if needed > free:
            raise _ExportRefused(f"the export needs {needed} bytes and {target.parent} has {free} free")
        _write_blobs(root, target, entries)
    except (OSError, ValueError) as error:
        shutil.rmtree(target, ignore_errors=True)
        raise _ExportRefused(f"writing the export failed ({type(error).__name__}: {error})") from error
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return target


_BUILD_ROOT_KEY = "joern_build_root"


def _build_root(root: Path, ctx: Context) -> Path:
    """The tree the graph is built from: an export of the keyed commit when the checkout is clean, else the checkout.

    A clean checkout is still a superset of its commit -- git-ignored files, a file `--assume-unchanged` or
    `--skip-worktree` hides from git status, symbolic links, a gitlink's files -- and the frontend reads all of
    it, so the engine is handed the commit itself, with or without a store. A dirty checkout is built as it stands,
    with the cache off (`off_dirty_tree`). The export is written once per change and every build of the change (one
    per build language since task 2.9) is pointed at it: it is the same commit. A refused export is kept as its
    words, so every build of the change fails alike and none writes the commit out again. The export goes when the
    change does.
    """
    if not _tree_clean(root, ctx):
        return root
    if _BUILD_ROOT_KEY not in ctx.__dict__:
        ctx.__dict__[_BUILD_ROOT_KEY] = _exported(root, ctx)
    built: Path | str = ctx.__dict__[_BUILD_ROOT_KEY]
    if isinstance(built, str):
        raise _ExportRefused(built)
    return built


def _exported(root: Path, ctx: Context) -> Path | str:
    """The export of the keyed commit, removed when the change goes, or the words of its refusal."""
    revision = _revision(root, ctx)
    if revision is None:
        return "git names no commit for HEAD"
    try:
        export = _export_commit(root, revision)
    except _ExportRefused as error:
        return str(error)
    weakref.finalize(ctx, shutil.rmtree, export, ignore_errors=True)
    return export

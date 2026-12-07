"""The image stamp of the dspy driver (design.md, Amendment 8): what the engine image is, written when it is built.

    python -m benchmarks.driver.image_stamp write [--path PATH] [--root DIR ...]   (the Dockerfile, as root)
    python -m benchmarks.driver.image_stamp show [--path PATH]                     (prints the digest to assert)

Amendment 8 asks for a stamp the image carries, written at build time, and a run that refuses when
`OUSAST_ENGINE_IMAGE_DIGEST` does not match it. An image cannot carry its own image digest: that digest is taken over
the image's layers, and a file holding it would be one of them. So the stamp is the nearest honest thing: the digest
of the files that decide the engine's answers and E0's report, read from the image's own files when it is built --
the Joern installation, the Java runtime, the Python environment with this project's package, and the driver's
benchmark directory (E0, this module and the book) -- together with the base image the build names (its tag and
digest, build arguments the stamp cannot read back from inside). `OUSAST_ENGINE_IMAGE_DIGEST` then names the stamp's
digest, not the image id, and `check_image` refuses a run when the two differ, or when the files under the stamped
roots no longer digest to the stamp: a source tree mounted over the package, a hand edit, another image's stamp.

The digest covers, per stamped root, every regular file's bytes and executable bit and every link's target, by its
path; a link is never followed. Byte-code caches are left out (`__pycache__`, `*.pyc`): Python writes them when E0
imports its modules, so they change at run time without changing the code. What the stamp cannot cover is the base
image's own files outside these roots (the system libraries, the interpreter's standard library): it records the
base image's digest as the build named it.

Files that digest to the stamp prove nothing about a run that starts other files. So `verify_running` refuses code that
runs from outside the roots, and `verify_engine` refuses a set PYTHONPATH and an engine found outside them: each program
the backend starts, found on PATH as the backend finds it, the java Joern's launchers start, and JAVA_HOME.

This module reads only the standard library, so the build can run it before anything it digests is checked.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

STAMP_PATH = Path("/etc/openultrasast/image-stamp.json")
STAMP_ROOTS = ("/opt/joern-cli", "/opt/java/openjdk", "/venv", "/app/benchmarks/driver")
BUILD_ARGUMENTS = ("TASK_BASE_TAG", "TASK_BASE_DIGEST")
IMAGE_ENV = "OUSAST_ENGINE_IMAGE_DIGEST"
VERSION = 1
_CONTENT = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
_SKIPPED_DIRECTORY = "__pycache__"
_SKIPPED_SUFFIX = ".pyc"
_CHUNK = 1 << 20


class StampRefused(RuntimeError):
    """The image stamp is absent, unreadable, or does not name the image or the digest the run asserts."""


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _entry(path: str) -> tuple[str, str, int] | None:
    """One stamped entry as (kind, detail, bytes): a file's digest and executable bit, a link's target; None to skip."""
    status = os.lstat(path)
    if stat.S_ISLNK(status.st_mode):
        target = os.readlink(path)
        return "link", target, len(target.encode("utf-8", "surrogateescape"))
    if stat.S_ISREG(status.st_mode):
        if path.endswith(_SKIPPED_SUFFIX):
            return None
        executable = "x" if status.st_mode & stat.S_IXUSR else "-"
        return "file", f"{_file_digest(path)} {executable}", status.st_size
    if stat.S_ISDIR(status.st_mode):
        return None
    return "other", stat.filemode(status.st_mode), 0


def _root_entries(root: str) -> list[tuple[str, str, str, int]]:
    """Every entry under one root as (path, kind, detail, bytes), never following a link."""
    if os.path.islink(root):
        raise StampRefused(f"the stamp root {root} is a link; a stamp reads a root where it is")
    if not os.path.isdir(root):
        raise StampRefused(f"the stamp root {root} does not exist or is no directory")
    entries = []
    for current, directories, files in os.walk(root, followlinks=False):
        directories[:] = sorted(name for name in directories if name != _SKIPPED_DIRECTORY)
        for name in (*directories, *files):
            path = os.path.join(current, name)
            found = _entry(path)
            if found is not None:
                entries.append((path, *found))
    return sorted(entries)


def _content(roots: Sequence[str | Path]) -> tuple[str, int, int]:
    """The digest of every entry under the roots, with how many entries and bytes it read."""
    digest = hashlib.sha256()
    files = size = 0
    for root in roots:
        for path, kind, detail, length in _root_entries(str(root)):
            digest.update(f"{kind}\0{path}\0{detail}\n".encode("utf-8", "surrogateescape"))
            files += 1
            size += length
    return digest.hexdigest(), files, size


def content_digest(roots: Sequence[str | Path]) -> str:
    """The digest of every file and link under the roots (module docstring); byte-code caches are left out."""
    return _content(roots)[0]


def _self_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def write_stamp(path: Path, roots: Sequence[str | Path], build: Mapping[str, str]) -> dict[str, Any]:
    """Digest the roots and write the stamp to `path`; refuse a missing root, a root that is a link, or no file."""
    digest, files, size = _content(roots)
    if files == 0:
        raise StampRefused(f"the stamp read no file under {', '.join(str(root) for root in roots)}: a stamp over nothing names nothing")
    body: dict[str, Any] = {
        "version": VERSION,
        "roots": [str(root) for root in roots],
        "content": digest,
        "files": files,
        "bytes": size,
        "build": dict(build),
    }
    stamp = {**body, "digest": _self_digest(body)}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(stamp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return stamp


def read_stamp(path: Path) -> dict[str, Any]:
    """The stamp at `path`, checked against its own digest; StampRefused when it is absent or does not hold."""
    path = Path(path)
    if not path.is_file():
        raise StampRefused(f"no image stamp at {path}: E0 runs only in the shipped image, which carries one (requirement 2.6)")
    try:
        stamp = json.loads(path.read_text(encoding="utf-8"))
        body = {key: stamp[key] for key in ("version", "roots", "content", "files", "bytes", "build")}
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise StampRefused(f"the image stamp at {path} cannot be read ({type(error).__name__})") from error
    if stamp.get("digest") != _self_digest(body):
        raise StampRefused(f"the image stamp at {path} does not digest to its own digest: it was edited after the build")
    return dict(stamp)


def _asserted(environ: Mapping[str, str]) -> str:
    """The digest the run asserts, as 64 hex: `sha256:<hex>` and the bare hex name the same stamp."""
    value = (environ.get(IMAGE_ENV) or "").strip()
    if not value:
        raise StampRefused(f"{IMAGE_ENV} is not set: the run asserts no image (print it with `image_stamp show` in the image)")
    match = _CONTENT.fullmatch(value)
    if match is None:
        raise StampRefused(f"{IMAGE_ENV}={value!r} names no content digest; it names the image stamp's digest")
    return match.group(1)


def check_image(path: Path, environ: Mapping[str, str]) -> dict[str, Any]:
    """The stamp, when the run asserts its digest and the stamped files still digest to it; otherwise StampRefused."""
    stamp = read_stamp(path)
    asserted = _asserted(environ)
    if asserted != stamp["digest"]:
        raise StampRefused(f"{IMAGE_ENV}={asserted} does not match the image stamp {stamp['digest']} at {path}")
    verify_files(stamp)
    return stamp


def verify_files(stamp: Mapping[str, Any]) -> None:
    """Refuse when the files under the stamp's roots no longer digest to the stamp's content."""
    digest, files, size = _content(stamp["roots"])
    if digest != stamp["content"]:
        raise StampRefused(
            f"the files under the stamped roots no longer digest to the stamp ({files} entries, {size} bytes read now; "
            f"{stamp['files']} entries, {stamp['bytes']} bytes at the build): another tree is mounted, or a file was edited"
        )


def verify_running(stamp: Mapping[str, Any], files: Sequence[str | Path]) -> None:
    """Refuse when a file of the code that runs lies outside every stamped root: a source tree put first on the path
    runs its own code while the stamped files still digest to the stamp."""
    roots = [os.path.abspath(root) for root in stamp["roots"]]
    for file in files:
        path = os.path.abspath(file)
        if not any(os.path.commonpath([path, root]) == root for root in roots):
            raise StampRefused(f"the code that runs, {path}, is not under the stamped roots ({', '.join(roots)})")


def _java(environ: Mapping[str, str]) -> tuple[str, str | None]:
    """The java Joern's launchers start (their `get_java_cmd`): `$JAVA_HOME/bin/java` when JAVA_HOME is not empty and
    that file is executable, otherwise the first `java` on PATH. The backend hands its engine processes this process's
    PATH and JAVA_HOME (`engine_session._ENGINE_PASSED`), so the launchers look where this process would."""
    home = environ.get("JAVA_HOME") or ""
    candidate = os.path.join(home, "bin", "java")
    if home and os.access(candidate, os.X_OK):
        return "java (from JAVA_HOME)", candidate
    return "java", shutil.which("java", path=environ.get("PATH"))


def engine_locations(programs: Sequence[str], environ: Mapping[str, str]) -> dict[str, tuple[str, str | None]]:
    """Each program as the backend finds it (`shutil.which` on PATH), the java its launchers start, and JAVA_HOME when
    set: by name, what to call it and where it was found (None when it was not)."""
    found: dict[str, tuple[str, str | None]] = {}
    if environ.get("JAVA_HOME"):
        found["JAVA_HOME"] = ("JAVA_HOME", environ["JAVA_HOME"])
    found.update({name: (name, shutil.which(name, path=environ.get("PATH"))) for name in programs})
    found["java"] = _java(environ)
    return found


def verify_engine(stamp: Mapping[str, Any], programs: Sequence[str], environ: Mapping[str, str]) -> dict[str, str]:
    """Refuse a non-empty PYTHONPATH, and an engine program, the java it starts or JAVA_HOME that is not found or that
    resolves (through every link, as the launchers resolve themselves) outside the stamped roots. Return each one's
    resolved path. The stamp proves the files under its roots; this proves the run starts those files."""
    if environ.get("PYTHONPATH"):
        raise StampRefused(f"PYTHONPATH is set ({environ['PYTHONPATH']}): the code that runs is the image's, unset it")
    roots = [os.path.realpath(root) for root in stamp["roots"]]
    resolved = {}
    for name, (called, found) in engine_locations(programs, environ).items():
        if found is None:
            raise StampRefused(f"no {called} on PATH: the engine this run would start is not the image's")
        path = os.path.realpath(found)
        if not any(os.path.commonpath([path, root]) == root for root in roots):
            raise StampRefused(f"the engine's {called}, {found} (resolved {path}), is not under the stamped roots ({', '.join(roots)})")
        resolved[name] = path
    return resolved


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    write = commands.add_parser("write", help="digest the stamped roots and write the stamp (the image build)")
    write.add_argument("--path", type=Path, default=STAMP_PATH)
    write.add_argument("--root", action="append", default=None, help=f"a root to digest (default: {', '.join(STAMP_ROOTS)})")
    show = commands.add_parser("show", help="check the stamp against the files and print its digest")
    show.add_argument("--path", type=Path, default=STAMP_PATH)
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "write":
            build = {name: os.environ.get(name, "") for name in BUILD_ARGUMENTS}
            stamp = write_stamp(args.path, args.root or STAMP_ROOTS, build)
            print(f"image stamp {stamp['digest']}: {stamp['files']} entries, {stamp['bytes']} bytes under {', '.join(stamp['roots'])}")
            return 0
        stamp = read_stamp(args.path)
        verify_files(stamp)
    except StampRefused as error:
        print(f"image stamp: {error}", file=sys.stderr)
        return 2
    print(stamp["digest"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The image stamp of the dspy driver (design.md, Amendments 8 and 17): what the engine image is, written when it is built.

    python -m benchmarks.driver.image_stamp write [--path PATH] [--root DIR ...] [--driver DIR ...]   (the Dockerfile)
    python -m benchmarks.driver.image_stamp show [--path PATH]          (prints the engine digest to assert)
    python -m benchmarks.driver.image_stamp show --all [--path PATH]    (prints "engine <digest>" and "code <digest>")

Amendment 8 asks for a stamp the image carries, written at build time, and a run that refuses when
`OUSAST_ENGINE_IMAGE_DIGEST` does not match it. An image cannot carry its own image digest: that digest is taken over
the image's layers, and a file holding it would be one of them. So the stamp is the nearest honest thing: digests of the
image's own files, read when it is built, in two parts (Amendment 17).

* The engine digest (`digest`): the files under the engine roots -- the Joern installation, the Java runtime and the
  Python environment -- without this project's own package, together with the base image the build names (its tag
  and digest, build arguments the stamp cannot read back from inside). `OUSAST_ENGINE_IMAGE_DIGEST` names this digest,
  and the Joern cache key carries it, so it changes only with what answers an engine question from outside the
  package. The producer's own modules are keyed by their content in the cache key itself (`annotations/cache_key.py`).
* The code digest (`code_digest`): this project's package as `pip install .` wrote it into the environment -- every
  top-level entry of site-packages and every other file its dist-info's RECORD lists (the package, its dist-info, its
  scripts) -- and the driver's benchmark directory. It is checked at start like the engine digest and written in E0's
  record and report, but it is no part of the Joern cache key: adding E1's code does not void the rows E0 stored.

Each digest covers, per stamped root, every regular file's bytes and executable bit and every link's target, by its
path; a link is never followed. Byte-code caches are left out (`__pycache__`, `*.pyc`): Python writes them when E0
imports its modules, so they change at run time without changing the code. What the stamp cannot cover is the base
image's own files outside these roots (the system libraries, the interpreter's standard library): it records the
base image's digest as the build named it.

Files that digest to the stamp prove nothing about a run that starts other files. So `verify_running` refuses code that
runs from outside the stamped code (the package and the driver), and `verify_engine` refuses a set PYTHONPATH and an
engine found outside the engine roots: each program the backend starts, found on PATH as the backend finds it, the java
Joern's launchers start, and JAVA_HOME.

This module reads only the standard library, so the build can run it before anything it digests is checked.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

STAMP_PATH = Path("/etc/openultrasast/image-stamp.json")
ENGINE_ROOTS = ("/opt/joern-cli", "/opt/java/openjdk", "/venv")
DRIVER_ROOT = "/app/benchmarks/driver"
PACKAGE = "openultrasast"
BUILD_ARGUMENTS = ("TASK_BASE_TAG", "TASK_BASE_DIGEST")
IMAGE_ENV = "OUSAST_ENGINE_IMAGE_DIGEST"
VERSION = 2
_ENGINE_FIELDS = ("version", "roots", "content", "files", "bytes", "build")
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


def _walk(root: str, skip: Collection[str]) -> list[tuple[str, str, str, int]]:
    entries = []
    for current, directories, files in os.walk(root, followlinks=False):
        kept = (name for name in directories if name != _SKIPPED_DIRECTORY and os.path.join(current, name) not in skip)
        directories[:] = sorted(kept)
        for name in (*directories, *files):
            path = os.path.join(current, name)
            found = None if path in skip else _entry(path)
            if found is not None:
                entries.append((path, *found))
    return entries


def _root_entries(root: str, skip: Collection[str] = ()) -> list[tuple[str, str, str, int]]:
    """Every entry under one root as (path, kind, detail, bytes), never following a link, leaving out the paths in
    `skip` (a directory there with everything under it). A root that is a regular file is its one entry."""
    root = _checked(root, files=True)
    if os.path.isfile(root):
        found = _entry(root)
        return [] if found is None else [(root, *found)]
    return sorted(_walk(root, {os.path.normpath(path) for path in skip}))


def _checked(root: str | Path, *, files: bool = False) -> str:
    """The root as a normal path; refuse a link, and a root that is no directory (nor a regular file, with `files`)."""
    root = os.path.normpath(str(root))
    if os.path.islink(root):
        raise StampRefused(f"the stamp root {root} is a link; a stamp reads a root where it is")
    if not (os.path.isdir(root) or (files and os.path.isfile(root))):
        raise StampRefused(f"the stamp root {root} does not exist or is no directory")
    return root


def _content(roots: Sequence[str | Path], skip: Collection[str] = ()) -> tuple[str, int, int]:
    """The digest of every entry under the roots but the skipped ones, with how many entries and bytes it read."""
    digest = hashlib.sha256()
    files = size = 0
    for root in roots:
        for path, kind, detail, length in _root_entries(str(root), skip):
            digest.update(f"{kind}\0{path}\0{detail}\n".encode("utf-8", "surrogateescape"))
            files += 1
            size += length
    return digest.hexdigest(), files, size


def content_digest(roots: Sequence[str | Path]) -> str:
    """The digest of every file and link under the roots (module docstring); byte-code caches are left out."""
    return _content(roots)[0]


def _self_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _dist_info(roots: Sequence[str | Path], package: str) -> Path:
    """The one dist-info directory of `package` in a Python environment under the roots."""
    found = sorted(match for root in roots for match in Path(root).glob(f"lib/python*/site-packages/{package}-*.dist-info"))
    if not found:
        raise StampRefused(f"the package {package} is not installed under the stamped roots ({', '.join(map(str, roots))})")
    if len(found) > 1:
        raise StampRefused(f"the package {package} is installed more than once: {', '.join(map(str, found))}")
    return found[0]


def _claimed(dist_info: Path) -> set[str]:
    """What a distribution's RECORD claims: each top-level entry of site-packages it lists a file under, and each file
    it lists outside site-packages, as normal paths."""
    site = str(dist_info.parent)
    try:
        with open(dist_info / "RECORD", encoding="utf-8", newline="") as stream:
            listed = [row[0] for row in csv.reader(stream) if row and row[0]]
    except OSError as error:
        raise StampRefused(f"the RECORD of {dist_info} cannot be read ({type(error).__name__})") from error
    paths = set()
    for name in listed:
        path = os.path.normpath(os.path.join(site, name))
        inside = os.path.relpath(path, site)
        paths.add(path if inside.startswith(os.pardir) else os.path.join(site, inside.split(os.sep, 1)[0]))
    return paths


def _owned_elsewhere(dist_info: Path) -> dict[str, str]:
    """What the other distributions beside `dist_info` claim (`_claimed`, their own dist-info directories among it),
    each by the dist-info that claims it. A dist-info without a RECORD claims nothing."""
    owned: dict[str, str] = {}
    for other in sorted(dist_info.parent.glob("*.dist-info")):
        if other != dist_info and (other / "RECORD").is_file():
            owned.update(dict.fromkeys([str(other), *_claimed(other)], other.name))
    return owned


def package_paths(roots: Sequence[str | Path], package: str = PACKAGE) -> list[str]:
    """What `pip install` wrote of `package`, from its dist-info's RECORD: each top-level entry of site-packages (the
    package itself, its dist-info) and each file outside site-packages (its scripts), as sorted paths. Refuse a RECORD
    that claims what another distribution's RECORD claims: that would move part of the environment out of the engine
    digest into the code digest."""
    dist_info = _dist_info(roots, package)
    paths = {str(dist_info), *_claimed(dist_info)}
    owned = _owned_elsewhere(dist_info)
    taken = sorted(path for path in paths if path in owned)
    if taken:
        named = ", ".join(f"{path} ({owned[path]})" for path in taken)
        raise StampRefused(f"the RECORD of {dist_info} claims what is owned by another distribution: {named}")
    return sorted(paths)


def _driver_roots(driver: Sequence[str | Path], roots: Sequence[str | Path]) -> list[str]:
    """The driver's directories, each refused when it lies under an engine root: its files would leave the engine
    digest for the code digest."""
    checked = [_checked(root) for root in driver]
    for path in checked:
        under = [root for root in roots if os.path.commonpath([os.path.abspath(path), os.path.abspath(root)]) == os.path.abspath(root)]
        if under:
            raise StampRefused(f"the driver root {path} lies under the engine root {under[0]}: its files would leave the engine digest")
    return checked


def _engine_body(stamp: Mapping[str, Any]) -> dict[str, Any]:
    return {key: stamp[key] for key in _ENGINE_FIELDS}


def _code_body(stamp: Mapping[str, Any]) -> dict[str, Any]:
    return {"version": stamp["version"], "code": stamp["code"]}


def write_stamp(
    path: Path,
    roots: Sequence[str | Path],
    build: Mapping[str, str],
    *,
    driver: Sequence[str | Path] = (DRIVER_ROOT,),
    package: str = PACKAGE,
) -> dict[str, Any]:
    """Digest the engine roots without the package, and the package with the driver; write the stamp to `path`.
    Refuse a missing root, a root that is a link, no file, the package not installed once under the roots, a RECORD
    that claims another distribution's files, and a driver directory under an engine root."""
    roots = [_checked(root) for root in roots]
    code_paths = sorted({*package_paths(roots, package), *_driver_roots(driver, roots)})
    digest, files, size = _content(roots, code_paths)
    if files == 0:
        raise StampRefused(f"the stamp read no file under {', '.join(str(root) for root in roots)}: a stamp over nothing names nothing")
    code_digest, code_files, code_size = _content(code_paths)
    code = {"package": package, "paths": code_paths, "content": code_digest, "files": code_files, "bytes": code_size}
    body: dict[str, Any] = {"version": VERSION, "roots": [str(root) for root in roots], "content": digest, "files": files, "bytes": size}
    body.update(build=dict(build), code=code)
    stamp = {**body, "digest": _self_digest(_engine_body(body)), "code_digest": _self_digest(_code_body(body))}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(stamp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return stamp


def read_stamp(path: Path) -> dict[str, Any]:
    """The stamp at `path`, checked against its two digests; StampRefused when it is absent or does not hold."""
    path = Path(path)
    if not path.is_file():
        raise StampRefused(f"no image stamp at {path}: E0 runs only in the shipped image, which carries one (requirement 2.6)")
    try:
        stamp = json.loads(path.read_text(encoding="utf-8"))
        if stamp.get("version") != VERSION:
            raise StampRefused(
                f"the image stamp at {path} is of version {stamp.get('version')}, not {VERSION}: it has no code digest "
                "apart from the engine digest; rebuild the image"
            )
        engine, code = _self_digest(_engine_body(stamp)), _self_digest(_code_body(stamp))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise StampRefused(f"the image stamp at {path} cannot be read ({type(error).__name__})") from error
    if (stamp.get("digest"), stamp.get("code_digest")) != (engine, code):
        raise StampRefused(f"the image stamp at {path} does not digest to its own digest: it was edited after the build")
    return dict(stamp)


def _asserted(environ: Mapping[str, str]) -> str:
    """The digest the run asserts, as 64 hex: `sha256:<hex>` and the bare hex name the same stamp."""
    value = (environ.get(IMAGE_ENV) or "").strip()
    if not value:
        raise StampRefused(f"{IMAGE_ENV} is not set: the run asserts no image (print it with `image_stamp show` in the image)")
    match = _CONTENT.fullmatch(value)
    if match is None:
        raise StampRefused(f"{IMAGE_ENV}={value!r} names no content digest; it names the image stamp's engine digest")
    return match.group(1)


def check_image(path: Path, environ: Mapping[str, str]) -> dict[str, Any]:
    """The stamp, when the run asserts its engine digest and the stamped files still digest to it; else StampRefused."""
    stamp = read_stamp(path)
    asserted = _asserted(environ)
    if asserted != stamp["digest"]:
        raise StampRefused(f"{IMAGE_ENV}={asserted} does not match the image stamp {stamp['digest']} at {path}")
    verify_files(stamp)
    return stamp


def verify_files(stamp: Mapping[str, Any]) -> None:
    """Refuse when the engine files or the code (the package and the driver) no longer digest to the stamp."""
    code = stamp["code"]
    digest, files, size = _content(stamp["roots"], code["paths"])
    if digest != stamp["content"]:
        raise StampRefused(
            f"the engine files under the stamped roots no longer digest to the stamp ({files} entries, {size} bytes read "
            f"now; {stamp['files']} entries, {stamp['bytes']} bytes at the build): another tree is mounted, or a file was edited"
        )
    digest, files, size = _content(code["paths"])
    if digest != code["content"]:
        raise StampRefused(
            f"the package and the driver no longer digest to the stamp's code digest ({files} entries, {size} bytes read "
            f"now; {code['files']} entries, {code['bytes']} bytes at the build): another tree is mounted, or a file was edited"
        )


def verify_running(stamp: Mapping[str, Any], files: Sequence[str | Path]) -> None:
    """Refuse when a file of the code that runs lies outside the stamped code (the package and the driver): a source
    tree put first on the path runs its own code while the stamped files still digest to the stamp."""
    roots = [os.path.abspath(root) for root in stamp["code"]["paths"]]
    for file in files:
        path = os.path.abspath(file)
        if not any(os.path.commonpath([path, root]) == root for root in roots):
            raise StampRefused(f"the code that runs, {path}, is not under the stamped roots of the code ({', '.join(roots)})")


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


def _show(stamp: Mapping[str, Any], both: bool) -> str:
    return f"engine {stamp['digest']}\ncode {stamp['code_digest']}" if both else str(stamp["digest"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    write = commands.add_parser("write", help="digest the stamped roots and write the stamp (the image build)")
    write.add_argument("--path", type=Path, default=STAMP_PATH)
    write.add_argument("--root", action="append", default=None, help=f"an engine root (default: {', '.join(ENGINE_ROOTS)})")
    write.add_argument("--driver", action="append", default=None, help=f"the driver's directory (default: {DRIVER_ROOT})")
    show = commands.add_parser("show", help="check the stamp against the files and print its engine digest")
    show.add_argument("--path", type=Path, default=STAMP_PATH)
    show.add_argument("--all", action="store_true", help="print the engine digest and the code digest, one per line")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "write":
            build = {name: os.environ.get(name, "") for name in BUILD_ARGUMENTS}
            stamp = write_stamp(args.path, args.root or ENGINE_ROOTS, build, driver=args.driver or (DRIVER_ROOT,))
            print(f"image stamp {stamp['digest']}: {stamp['files']} entries, {stamp['bytes']} bytes under {', '.join(stamp['roots'])}")
            print(f"code digest {stamp['code_digest']}: {stamp['code']['files']} entries under {', '.join(stamp['code']['paths'])}")
            return 0
        stamp = read_stamp(args.path)
        verify_files(stamp)
    except StampRefused as error:
        print(f"image stamp: {error}", file=sys.stderr)
        return 2
    print(_show(stamp, args.all))
    return 0


if __name__ == "__main__":
    sys.exit(main())

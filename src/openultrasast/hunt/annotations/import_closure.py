"""Every module of this project the Joern path can import, by content (design.md Amendment 17; task 4.4).

The engine image's digest covers the engine, the JDK and third-party Python, not this project's own package, so
every module of `openultrasast` that can change a stored Joern row must be in the key by its bytes. The set is not
listed by hand; a key cannot be completed by listing what is thought to matter (tasks.md, notes of 2.3 and 2.6).
It is the static import closure of the producer's package: this package and every module in it, then every module
of `openultrasast` that any of them names in an `import` or `from ... import` statement at any depth (a function's
own imports and the `TYPE_CHECKING` ones included), and so on, with the packages above each module, because
importing a module runs them. `from X import name` names `X` and, when it is one, the submodule `X.name`.

The set is read from the source files, not from `sys.modules`: which modules a process happened to import first,
and which lazy imports have already run, change nothing, so the E0 driver, a test run and the hunt runner key the
same set. Parsing every module whole would take seconds, so each file is scanned for the lines an import statement
can start on, and only those statements are parsed; a scanned line that is not an import (prose in a docstring)
does not parse and names nothing. `tests/test_hunt_annotations_cache_key.py` checks the scan against parsing the
whole file for every module of the package. Imports by a computed name (`importlib.import_module(name)`) are not
followed; the package has none that name a module of its own.

The digests are read once per process, at the first key, from where the interpreter loaded each module (its
`__file__`) or, for a module not imported yet, from its file in the package.
"""

from __future__ import annotations

import ast
import functools
import hashlib
import re
import sys
from collections.abc import Iterator
from pathlib import Path

_PACKAGE = __name__.rpartition(".")[0]
_ROOT = __name__.partition(".")[0]

# A line an import statement can start on: `import x`, `from x import y`, `from . import y`.
_IMPORT_START = re.compile(r"[ \t]*(?:import[ \t]+[\w.]|from[ \t]*\.|from[ \t]+\w)")


def _module_path(name: str) -> Path | None:
    """The file of a module of this project by its name, read from the package on disk: a package's `__init__.py`
    before a module of the same name, as the interpreter finds them; None for any other name."""
    parts = name.split(".")
    if parts[0] != _ROOT:
        return None
    base = Path(str(sys.modules[_ROOT].__file__)).parent.joinpath(*parts[1:])
    for path in (base / "__init__.py", base.with_suffix(".py") if len(parts) > 1 else None):
        if path is not None and path.is_file():
            return path
    return None


def _statements(text: str) -> Iterator[str]:
    """Each import statement of a source, as text that parses on its own.

    A statement starts on a line `_IMPORT_START` matches and continues while a parenthesis is open or a line ends
    in a backslash. Comments are dropped first (an import statement holds no string). A candidate that does not
    parse is not a statement; the scan goes on at the next line, so a stray parenthesis in prose hides nothing.
    """
    lines = [line.split("#", 1)[0].rstrip() for line in text.splitlines()]
    index = 0
    while index < len(lines):
        if not _IMPORT_START.match(lines[index]):
            index += 1
            continue
        end, statement = index, lines[index].strip()
        while (statement.count("(") > statement.count(")") or statement.endswith("\\")) and end + 1 < len(lines):
            end += 1
            statement += "\n" + lines[end]
        try:
            ast.parse(statement)
        except SyntaxError:
            index += 1
            continue
        yield statement
        index = end + 1


def _named(package: str, node: ast.stmt) -> set[str]:
    """The absolute names one import statement names, its relative ones resolved against `package`."""
    if isinstance(node, ast.Import):
        return {alias.name for alias in node.names}
    if not isinstance(node, ast.ImportFrom):
        return set()
    base = node.module or ""
    if node.level:
        parts = package.split(".")
        base = ".".join([*parts[: len(parts) - node.level + 1], *([node.module] if node.module else [])])
    return {base, *(f"{base}.{alias.name}" for alias in node.names if alias.name != "*")}


def _imported_names(name: str, path: Path) -> set[str]:
    """Every name the import statements of module `name` (read from `path`) name, absolute, whatever their package."""
    package = name if path.name == "__init__.py" else name.rpartition(".")[0]
    found: set[str] = set()
    for statement in _statements(path.read_bytes().decode("utf-8")):
        for node in ast.parse(statement).body:
            found |= _named(package, node)
    return found


def _with_packages(name: str) -> list[str]:
    """A module and every package above it, which importing it runs."""
    parts = name.split(".")
    return [".".join(parts[:depth]) for depth in range(1, len(parts) + 1)]


@functools.cache
def closure_names() -> tuple[str, ...]:
    """The modules of this project the producer's package can import, by name, sorted. Once per process."""
    package = _module_path(_PACKAGE)
    if package is None:
        raise FileNotFoundError(_PACKAGE)
    pending = [_PACKAGE, *(f"{_PACKAGE}.{path.stem}" for path in package.parent.glob("*.py") if path.stem != "__init__")]
    found: dict[str, Path] = {}
    while pending:
        name = pending.pop()
        path = None if name in found else _module_path(name)
        if path is None:
            continue
        found[name] = path
        pending.extend(_with_packages(name))
        pending.extend(_imported_names(name, path))
    return tuple(sorted(found))


def _module_bytes(name: str) -> bytes:
    """A module's bytes, read from where the interpreter loaded it (its `__file__`), or from its file in the package
    when it is not imported yet."""
    loaded = getattr(sys.modules.get(name), "__file__", None)
    path = Path(loaded) if loaded else _module_path(name)
    if path is None:
        raise FileNotFoundError(name)
    return path.read_bytes()


@functools.cache
def closure_digests() -> tuple[tuple[str, str], ...]:
    """The sha256 of every module of `closure_names`, by module name, sorted. Read once per process."""
    return tuple((name, hashlib.sha256(_module_bytes(name)).hexdigest()) for name in closure_names())

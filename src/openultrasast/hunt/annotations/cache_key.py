"""The key of a Joern row in the memory store, or why the cache is off for the row (design.md, "Cache").

The cache (task 2.3; design.md, "Cache"; Requirement 2.8, 5.7). `joern_producer(store)` keeps the
producer's results in a memory store through its blob calls (`put_blob("annotations/joern", ...)`); the
store is handed in, never opened here, and the package's `JOERN` has none, so it reads and writes nothing.
A row's key is the sha256 over the closed input set and the question, read when the row is asked: the
repository (the origin remote, as `memory.repo_key` names it) and the commit checked out, which names
the export; the asked subject -- path, name, span and the file's spans -- with the digest of its content
(the span's lines with the decorators written above them, or the whole file for a module-level subject,
which the file's span structure decides); the asked file's language; what the graph that answers the row is built
from besides the tree -- the language handed to `backend.build` (since task 2.9 the build language of the asked file's
own language, `engine_session._asked_build`: a JavaScript and a TypeScript row name the one jssrc2cpg build that
answers both, a Python row its pysrc2cpg build, so rows of two builds never share an entry and an entry is served only
for the build that made it, whatever the other files of the change), the installed engine
(`engine_runtime_identity`: the frontend that build language names) with the frontend input policy and the operator's
`JAVA_TOOL_OPTIONS`, and the heap setting; the constructed engine environment but for HOME and TMPDIR; per question its family and the
digests of the `.sc` file the backend runs, of the spec and of the parameters of the question as asked
(`_requests`: `callDepth`, `parameterSources`, `contextEvidence` and the rest, with the source's name of the
subject; for a repeated method name the taint query is sent the graph's numbered name instead, `value1` for
`value`, which the dominance answer over the keyed commit's graph resolves, so it is a function of the keyed
inputs and not a part of its own); the start-up scripts that shape the
graph (`census.sc`, `overlay.sc`); the digests of the code that builds, renders, sends and reads the questions --
`cpg/backend.py`, this package's own `__init__.py` (`code`), and every other module of this package (`modules`,
since task 2.6 split the one module in two producers and the cache; the package is listed where the interpreter
loaded it, so a module added to it is in the key without anyone adding it; an edit to any module of the package, task
2.9's included, voids every entry stored before it); since task 4.4 the bytes of every module of this project the
Joern path can import (`closure`, `import_closure`: the static import closure of this package, found by construction
and read once per process), because by Amendment 17 the image digest no longer covers this project's own package;
 the image digest, the Joern version, the census contract version, and the producer version
(version 3 since task 2.8, which resolves a repeated method name by Joern's numbered name and sends the taint
query that name; version 2 since task 2.5, whose statements and decorator subjects differ from version 1's for the
same input; so no entry of an earlier version is served). Any changed part is a miss; there is no other pruning. Two
subjects of one file differ at least in their span, so they never share a key; two module-level
locations of one file are one subject and share one, and so are a decorator line and a body line of one
function. The engine's own graph cache is used as it is. The key names a
commit, so a checkout that differs from it -- a modified tracked file, an untracked file, or a git
that cannot say (`git status --porcelain --untracked-files=all`) -- turns the cache off for the
change: "off_dirty_tree", nothing read and nothing written.
"""

from __future__ import annotations

import contextlib
import ctypes
import functools
import hashlib
import importlib
import json
import locale
import logging
import os
import pkgutil
import re
from collections.abc import Mapping
from dataclasses import dataclass, fields, is_dataclass
from pathlib import Path

from ... import source
from ...cpg import backend as cpg_backend
from ...cpg.backend import HEAP_ENV, engine_runtime_identity
from ...cpg.census import CENSUS_CONTRACT_VERSION
from ...memory import MemoryStore, repo_key
from ...memory import image_digest as reference_digest
from ..producers import Context, _Absent
from . import asked_subject, import_closure, shared
from .asked_subject import _Asked
from .commit_export import _git_line, _revision, _tree_clean
from .engine_session import _INCLUDE_BUILD_CONFIGS, _INCLUDE_TESTS, _UTF8_LOCALE, _asked_build, _stable_environment

# The package whose modules build, render, send and read the questions; its logger is the one the producer used
# before the split, under the same name.
_PACKAGE = __name__.rpartition(".")[0]
log = logging.getLogger(_PACKAGE)


_STARTUP_SCRIPTS = ("census", "overlay")


_IDENTITY_KEY = "joern_cache_identity"


_BUILD_IDENTITY_KEY = "joern_cache_build"
_CONTENT_DIGEST = re.compile(r"(?:sha256:)?([0-9a-f]{64})")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    """One byte form per JSON value: sorted keys, no spaces, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _plain(value: object) -> object:
    """A spec as JSON values: a dataclass by its fields, a mapping by its items, a sequence as a list."""
    if is_dataclass(value) and not isinstance(value, type):
        return {spec_field.name: _plain(getattr(value, spec_field.name)) for spec_field in fields(value)}
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _locale_available(name: str) -> bool:
    """Can the C library load the locale `name`? Asked in-process (`newlocale`, then `freelocale`): nothing starts."""
    try:
        libc = ctypes.CDLL(None)
        newlocale, freelocale = libc.newlocale, libc.freelocale
    except (OSError, AttributeError):
        return False
    newlocale.restype, newlocale.argtypes = ctypes.c_void_p, (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p)
    freelocale.restype, freelocale.argtypes = None, (ctypes.c_void_p,)
    handle = newlocale(1 << locale.LC_CTYPE, name.encode("ascii"), None)
    if not handle:
        return False
    freelocale(handle)
    return True


@functools.cache
def _has_utf8_locale() -> bool:
    """Is the engine's pinned locale there? Once per process. Without it a JVM falls back to ASCII names and output,
    whatever `LC_ALL` says, so its answers are not the ones the key describes."""
    return _locale_available(_UTF8_LOCALE)


def _image_digest() -> str | None:
    """The engine image's content digest from `OUSAST_ENGINE_IMAGE_DIGEST` as 64 hex, or None.

    Docker prints an image id as `sha256:<hex>`, podman as the bare hex, a pinned reference reads
    `<name>@sha256:<hex>`: one content, one key. A tag (`openultrasast:dev`) or any other value names no
    content -- two different images would share entries under it -- so it keys nothing.
    """
    match = _CONTENT_DIGEST.fullmatch(reference_digest((os.environ.get(shared.JOERN_IMAGE_ENV) or "").strip()))
    return match.group(1) if match else None


def _repository_identity(root: Path, ctx: Context) -> tuple[str, str] | None:
    """The repository and the commit checked out, once per change, or None when either cannot be named.

    The repository is the origin remote as the store names repositories (`memory.repo_key`: host, owner
    and name, credentials dropped); the commit is HEAD's full id, which the Context proves is the change's
    head before any source is read.
    """
    if _IDENTITY_KEY not in ctx.__dict__:
        origin = _git_line(root, "config", "--get", "remote.origin.url")
        revision = _revision(root, ctx)
        identity: tuple[str, str] | None = None
        if origin is not None and revision is not None:
            with contextlib.suppress(ValueError):
                identity = (repo_key(origin), revision)
        ctx.__dict__[_IDENTITY_KEY] = identity
    found: tuple[str, str] | None = ctx.__dict__[_IDENTITY_KEY]
    return found


def _subject_digest(asked: _Asked, text: str) -> str:
    """The digest of the asked subject's own source: its lines with the decorators written above them, or the whole
    file at module level.

    A function's decorators are part of the question about it (Amendment 4): an edited `@login_required` over the same
    span is other content. A module-level subject is the file's lines outside every function and anonymous span, so
    the file's whole span structure decides it, and its digest is the whole file's.
    """
    if asked.start is None or asked.end is None:
        return _sha256(text.encode("utf-8"))
    first = asked.start if asked.head is None else asked.head
    return _sha256("\n".join(text.splitlines()[first - 1 : asked.end]).encode("utf-8"))


def _question(family: str, query: str, spec: object, params: Mapping[str, object], queries: Path) -> dict[str, object]:
    """One question of the row: its family, the digests of the script the backend runs, of the spec, and of
    the parameters of the question as asked (`_requests`, by the source's name of the subject). For a repeated
    method name the taint query is sent the graph's numbered name instead (`engine_answers._resolved`), a function
    of the keyed commit's graph and of this package's code, both in the key."""
    return {
        "family": family,
        "query": query,
        "query_digest": _sha256((queries / f"{query}.sc").read_bytes()),
        "spec_digest": _sha256(_canonical(_plain(spec))),
        "params_digest": _sha256(_canonical(_plain(params))),
    }


def _file_digest(module: str) -> str:
    """The digest of a loaded module's file, read now from where the interpreter loaded it (its `__file__`)."""
    return _sha256(Path(str(importlib.import_module(module).__file__)).read_bytes())


def _code_digests() -> dict[str, str]:
    """The digests of the code that builds, sends and reads the questions, read from the installed files now.

    This package renders the parameters and reads the answers; `cpg/backend.py` filters and renders the
    parameters onto the command line and parses the fenced payload. `JoernBackend.graph_identity` keys
    the graph cache on its own module's bytes the same way. "annotations" is the package's own `__init__.py`;
    its other modules are `_module_digests`.
    """
    return {
        "annotations": _file_digest(_PACKAGE),
        "backend": _sha256(Path(cpg_backend.__file__).read_bytes()),
    }


def _module_digests() -> dict[str, str]:
    """The digest of every module of this package but its `__init__.py`, by module name (task 2.6).

    The modules are found by listing the package where the interpreter loaded it (`pkgutil.iter_modules`), never
    from a list kept by hand, so a module added to the producer is in the key without anyone adding it. Every module
    of the package is on the Joern path: the trace producer's `_show` renders the Joern answers too.
    """
    package = importlib.import_module(_PACKAGE)
    names = sorted(info.name for info in pkgutil.iter_modules(package.__path__))
    return {name: _file_digest(f"{_PACKAGE}.{name}") for name in names}


def _build_identity(ctx: Context, language: str) -> dict[str, str]:
    """What the graph built for `language` is built from besides the tree, once per build language of a change.

    The language `backend.build` is handed (`engine_session._build_language`), which picks the frontend and the
    build path; the installed engine as the backend's own graph cache names it (`engine_runtime_identity`: the
    launcher, the joern-cli jar, the frontends' jars and launchers, the jssrc2cpg retention adaptation and
    astgen, the frontend input policy, and the operator's `JAVA_TOOL_OPTIONS`) -- the one frontend the declared
    language names: since task 2.7 joern-parse is told the language (`--language pythonsrc`), and every
    other path of the build runs that same frontend (jssrc2cpg directly, php2cpg sharded, the frontend a failed
    joern-parse is retried with), or none, when the backend refuses a language it cannot name. Since task 2.9 every
    build declares the asked file's language, so no build is left to joern-parse's majority pick. And the heap
    setting the backend reads (`OPENULTRASAST_CPG_HEAP_MB`), because nothing here shows that a JVM short of memory
    always fails rather than answering less. The heap also reaches the engine as the `-J-Xmx` flag on the command
    line, which the keyed environment does not carry, so it stays here.
    """
    identities: dict[str, dict[str, str]] = ctx.__dict__.setdefault(_BUILD_IDENTITY_KEY, {})
    if language not in identities:
        engine = engine_runtime_identity(include_tests=_INCLUDE_TESTS, include_build_configs=_INCLUDE_BUILD_CONFIGS, language=language)
        identities[language] = {"language": language, "engine": engine, "heap_mb": (os.environ.get(HEAP_ENV) or "").strip()}
    return identities[language]


def _joern_key_parts(path: str, line: int, ctx: Context, image: str, identity: tuple[str, str]) -> dict[str, object]:
    """Everything the row's answer depends on, as JSON values, read now (design.md, "Cache").

    The repository and the revision; the asked subject (path, name, span and the file's spans) and the
    digest of its content; the asked file's language; what the graph that answers this row is built from besides
    the tree (`_build_identity` of the asked file's build language: that language, the installed engine for it, the
    JVM options and the heap), read without starting a session;
    the environment every engine process is handed, but for its unstable HOME and TMPDIR
    (`_stable_environment`); per question its family and the digests of the script the backend runs, of the spec and of the
    parameters it is sent; the start-up scripts that shape the graph; the digests of this package's modules and of
    `cpg/backend.py`; the digest of every module of this project the Joern path can import (`closure`); the image
    digest and the Joern version; the producer version, whose change voids the producer's stored annotations.
    Scripts and modules are read from where the backend and the interpreter read them, at call time; the closure
    once per process.
    """
    language = source.canonical_language(shared.detect_language(ctx.root / path))
    taint_spec = shared.taint_specs(language=language).get(shared._TAINT_FAMILY)
    dominance_spec = shared.dominance_specs(language=language).get(shared._DOMINANCE_FAMILY)
    if taint_spec is None or dominance_spec is None:
        raise _Absent("language_unsupported")
    asked = asked_subject._asked(path, line, ctx)
    requests = shared._requests(taint_spec, dominance_spec, asked, language=language)
    queries = Path(cpg_backend.QUERIES_DIR)
    repository, revision = identity
    return {
        "producer": "joern",
        "producer_version": shared.JOERN_VERSION,
        "census_contract_version": CENSUS_CONTRACT_VERSION,
        "repository": repository,
        "revision": revision,
        "path": asked.path,
        "subject": {"name": asked.name, "start": asked.start, "end": asked.end, "spans": [list(span) for span in asked.spans]},
        "content": _subject_digest(asked, ctx.read(path)),
        "language": language,
        "build": _build_identity(ctx, _asked_build(ctx, path)),
        # A plain backend of the class the session builds with: no runner, never built, nothing started. Only its
        # JVM environment is read; the session hands its engine processes the same (`_engine_environment`).
        "engine_environment": _stable_environment(
            cpg_backend.JoernBackend(include_tests=_INCLUDE_TESTS, include_build_configs=_INCLUDE_BUILD_CONFIGS)
        ),
        "questions": [
            _question(shared._TAINT_FAMILY, "taint", taint_spec, requests["taint"], queries),
            _question(shared._DOMINANCE_FAMILY, "dominance", dominance_spec, requests["dominance"], queries),
        ],
        "startup_scripts": {name: _sha256((queries / f"{name}.sc").read_bytes()) for name in _STARTUP_SCRIPTS},
        "code": _code_digests(),
        "modules": _module_digests(),
        "closure": dict(import_closure.closure_digests()),
        "image_digest": image,
        "joern_version": shared._version_text(),
    }


@dataclass(frozen=True)
class _Key:
    """A row's entry in a store: the blob name and the key parts it is the digest of."""

    store: MemoryStore
    name: str
    parts: dict[str, object]


@dataclass
class _CacheSlot:
    """What the cache did for one row (`JOERN_CACHE_STATES`; "miss" until the row is settled), under which key."""

    state: str
    key: _Key | None = None


def _cache_slot(store: MemoryStore | None, root: Path, path: str, line: int, ctx: Context) -> _CacheSlot:
    """The row's key, or why the cache is off for it. Reads the source and the scripts; starts no engine."""
    if store is None:
        return _CacheSlot("off_no_store")
    image = _image_digest()
    if image is None:
        return _CacheSlot("off_no_image_digest")
    if not _has_utf8_locale():
        return _CacheSlot("off_no_utf8_locale")
    identity = _repository_identity(root, ctx)
    if identity is None:
        return _CacheSlot("off_no_repository")
    if not _tree_clean(root, ctx):
        return _CacheSlot("off_dirty_tree")
    try:
        parts = _joern_key_parts(path, line, ctx, image, identity)
        name = _sha256(_canonical(parts))
    except Exception as error:
        # The engine computes this row and states its own failure (an unsupported language, an unreadable
        # source); the cache only stays out of it, and never raises into the run.
        log.debug("joern cache: no key for %s:%s (%s)", path, line, type(error).__name__)
        return _CacheSlot("off_no_key")
    return _CacheSlot("miss", _Key(store, name, parts))

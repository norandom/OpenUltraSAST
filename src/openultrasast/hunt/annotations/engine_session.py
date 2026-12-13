"""The head revision's engine session: one graph per revision, built from the closed input set with the instrument on.

The closed input set (task 2.3, after a debug pass of 2026-12-05). An engine handed this process's
environment and the working tree reads two open sets that no key can list: the environment (a run with
`LC_ALL=C` read a function named with a non-ASCII letter as ASCII, answered "dominance_function_unresolved"
with exit 0, and stored it for every later run) and the working tree (git-ignored `.js` files made
joern-parse graph a Python checkout as JavaScript, and "source_file_absent_from_graph" was stored under the
clean checkout's key). So the engine reads exactly three things:

* the export of the keyed commit (`_build_root`, `commit_export`, whose docstring states how it is written and
  what a dirty checkout gets instead);
* the asserted image (`OUSAST_ENGINE_IMAGE_DIGEST`), whose installation is also keyed by its bytes;
* the constructed engine environment (`_engine_environment`), keyed but for two unstable entries: from the
  backend's JVM environment only `PATH`, `JAVA_HOME`, `JAVA_TOOL_OPTIONS` (the operator's options, then the
  backend's heap, then `-Dfile.encoding`, `-Dstdout.encoding` and `-Dstderr.encoding` as UTF-8, last so that
  they win), `OUSAST_INCLUDE_TESTS` and `OUSAST_INCLUDE_BUILD_CONFIGS`; pinned `LANG` and `LC_ALL` to
  C.UTF-8 and `TZ` to UTC. The unstable pair is `HOME`, a new empty directory per session, and `TMPDIR`. Neither
  can change an answer in the shipped image: an empty HOME holds nothing to read, and the scratch path reaches no
  column, since a row counts only under the asked file's repository-relative path. The HOME half holds only in the
  image: the JVM takes its `user.home` from the password file, not from the HOME it is handed, so outside the image
  the engine's JVMs see the running user's own home directory, which no key part names. A C library without
  C.UTF-8 would leave the pinned locale unmet, so the cache is then off ("off_no_utf8_locale", asked once per
  process in-process, never by a JVM).

One engine process starts outside this set: the availability probe (`backend.available()`, which runs `joern
--help` unless `OPENULTRASAST_JOERN_PROBE` decides without it) runs with this process's environment, before the
meter and outside it. Its yes or no cannot reach a stored row: a no is "engine_did_not_start", which is never
stored, and a yes only lets the metered work begin, whose answers make the row.

What the operator loses: `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS` and `JAVA_OPTS`, any locale or time zone
setting, `NODE_OPTIONS` (astgen), `PHPRC` (php2cpg's interpreter), a HOME of their own, and every other
variable, reach no engine process. JVM options go through `JAVA_TOOL_OPTIONS`, which is keyed; a variable
the backend adds to its JVM environment later is dropped until it is passed on and keyed here (a unit
test fails on it).

One graph per build language of a change (task 2.9; design.md, Amendment 14). A row is answered by a graph built for
its own file's language (`_asked_build`), never for the change's: before, one graph per change was built for the
changed files' dominant language, and a row of the other language was asked of a graph that could not hold its file
("source_file_absent_from_graph"). Languages the backend builds alike share one graph (`_build_language`): JavaScript
and TypeScript are one jssrc2cpg build, which holds .js, .jsx, .mjs, .cjs, .ts and .tsx files whichever of the two it
is declared as (measured in the image, 2026-12-07; a .d.ts file is in neither). A session is started by the first
row that needs it and kept on the Context for the rest of the change (`_engine_session`), so a change whose rows are
all of one language starts one build, as before, and one whose rows are all hits starts none. Each session keeps the
closed input set above: its own meter, its own empty HOME, the constructed environment; the export of the keyed commit
is written once per change and shared by its sessions (`commit_export._build_root`), since it is one tree. Rows are
computed one after another and the backend runs every build and every query as a process of its own that ends with
it (no engine server: the producer's backend has no execution budget, so `session_transport` never applies), so two
JVMs of one change never run at once; what two sessions hold at once is their graphs on disk under TMPDIR, until the
change is done. A build that fails or is refused fails only the rows of its language.

A failed overlay step ends the session (task 4.4 part b; design.md, Amendment 18). The backend keeps the raw graph after
a failed overlay step for its other callers; this producer's backend does not (`falls_back_to_raw_graph` off), so the
build fails with the step's own cause (its memory exhaustion, its timeout, or the backend's refusal with the line the
step printed), and every row of that build language reads it without another process. In the first E0 run every
overlay step that failed did so out of heap, and the census on the raw graph then redid the overlays until the 300 s
query ceiling: a memory failure read as "engine timed out", after another five minutes.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
import weakref
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ...cpg import backend as cpg_backend
from ...cpg.backend import CpgResult, JoernBackend
from ...cpg.census import CENSUS_CONTRACT_VERSION, BuildEvidence, CensusContractError
from ..producers import Context
from . import shared
from .commit_export import _build_root, _ExportRefused
from .engine_edge import _EngineMeter, _failure_reason


@dataclass
class _EngineSession:
    """One build's engine work: the graph's query handle beside the instrument record."""

    result: CpgResult | None
    meter: _EngineMeter
    image_digest: str | None
    engine_version: str | None
    source_bytes: int
    graph_files: tuple[str, ...]
    input_proof_path: str | None = None
    input_proof_bytes: int = 0
    graph_bytes: int = 0
    contract_version: str | None = None
    questions_started: int = 0
    questions_answered: int = 0
    reason: str | None = None
    # How many outcomes are the build and overlay/evidence preparation: every row stands on them.
    startup_outcomes: int = 0
    # The tree the graph was built from (`_build_root`): the export of the keyed commit, or the working tree.
    build_root: Path | None = None
    # The language the graph was declared to `backend.build` with (`_build_language`): one session per such language.
    language: str = ""


# The frontend input policy every build of this producer uses (`JoernBackend.include_tests` and
# `include_build_configs`, handed to the frontends as `OUSAST_INCLUDE_TESTS` and `OUSAST_INCLUDE_BUILD_CONFIGS`).
_INCLUDE_TESTS = True
_INCLUDE_BUILD_CONFIGS = True


def _build_route(language: str) -> tuple[object, ...]:
    """How `JoernBackend.build` builds a graph declared as `language`, read from the backend's own per-language tables:
    the frontend, the `--language` joern-parse is told (None when the language has none), the sharded route, the
    source extensions, the interpreter and its parser script. Nothing is started."""
    name = language.lower()
    option = cpg_backend._declared_language_option(name)
    return (
        cpg_backend._FRONTENDS.get(name),
        None if option is None else tuple(option),
        name in cpg_backend._PREFER_FRONTEND,
        cpg_backend._LANGUAGE_EXTENSIONS.get(name),
        cpg_backend._INTERPRETERS.get(name),
        cpg_backend._FRONTEND_PARSER.get(name),
    )


def _build_language(language: str) -> str:
    """The language a graph that answers a file of `language` is built for: one per graph the backend would build.

    Languages the backend builds alike share one graph, named by the first of them in the alphabet: javascript and
    typescript both run jssrc2cpg directly (declared either way, one graph holds the same .js, .jsx, .mjs, .cjs, .ts
    and .tsx files, measured in the image), c and c_cpp both tell joern-parse `newc`. Derived from the backend's
    tables (`_build_route`), never kept here; the tables do not show the JavaScript and TypeScript branch of
    `_build_one_graph`, so a unit test runs the backend for every language it names and fails when this reading and
    its commands part. A language the backend has no frontend for keeps its own name: it is refused by name and
    refuses no other language's build.
    """
    route = _build_route(language)
    return min((name for name in cpg_backend._FRONTENDS if _build_route(name) == route), default=language)


def _asked_build(ctx: Context, path: str) -> str:
    """The build that answers a row of `path`: the build language of the asked file's own language. Starts nothing."""
    return _build_language(shared.detect_language(ctx.root / path))


def _same_file(graph_name: str, path: str, root: Path) -> bool:
    """Is the census name this very file? Exact equality after `./` normalisation, never a shared tail.

    `src/index.ts` is not `packages/x/src/index.ts`, and `app.py` is not `webapp.py`. An absolute census
    name counts only when it lies under `root` and is then the same relative path.
    """
    name = graph_name.removeprefix("./")
    wanted = path.removeprefix("./")
    candidate = Path(name)
    if candidate.is_absolute():
        for base in (root, root.resolve()):
            with contextlib.suppress(ValueError):
                return candidate.relative_to(base).as_posix() == wanted
        return False
    return name == wanted


def _file_in_graph(path: str, files: Sequence[str], root: Path) -> bool:
    return any(_same_file(name, path, root) for name in files)


def _dispose(result: CpgResult) -> None:
    if result.cleanup is not None:
        result.cleanup()


def _build_failure_reason(meter: _EngineMeter, backend: JoernBackend) -> str:
    """The decisive process failure, or the typed evidence refusal after a successful process."""
    reason = _failure_reason(meter, refused=backend.last_failure)
    evidence_failure = getattr(backend, "last_evidence_failure", None)
    process_succeeded = not meter.outcomes or meter.outcomes[-1] == "ok"
    if isinstance(evidence_failure, CensusContractError) and process_succeeded:
        return shared._evidence_reason(evidence_failure)
    return reason


def _carried_evidence_is_usable(session: _EngineSession, result: CpgResult) -> bool:
    """Populate the session from fresh evidence, or dispose and name why no question may run."""
    evidence = result.build_evidence
    if not isinstance(evidence, BuildEvidence) or evidence.contract_version != CENSUS_CONTRACT_VERSION:
        _dispose(result)
        session.reason = "engine_failure"
        return False
    census = evidence.census
    session.graph_files = census.file_names
    session.source_bytes = evidence.source_bytes
    session.input_proof_path = evidence.input.path
    session.input_proof_bytes = evidence.input.bytes_read
    session.graph_bytes = evidence.graph_bytes
    session.contract_version = evidence.contract_version
    if not census.file_names or census.files == 0 or evidence.source_bytes <= 0 or evidence.input.bytes_read <= 0:
        _dispose(result)
        session.reason = "no_source_bytes"
        return False
    if evidence.graph_bytes <= 0:
        _dispose(result)
        session.reason = "engine_failure"
        return False
    if census.shards > 1:
        _dispose(result)
        session.reason = f"{shared._GRAPH_INCOMPLETE}: graph has {census.shards} shards"
        return False
    return True


# The engine environment (module docstring, "The closed input set"). Passed on from the backend's JVM environment
# and keyed: the search path and the JDK the launchers start, the JVM options (the operator's, the backend's heap,
# and the encodings appended here so that they win), and the frontend input policy. Pinned and keyed: the locale and
# the time zone. Every other variable of the process stays out of every engine process.
_ENGINE_PASSED = ("PATH", "JAVA_HOME", "JAVA_TOOL_OPTIONS", "OUSAST_INCLUDE_TESTS", "OUSAST_INCLUDE_BUILD_CONFIGS")
_UTF8_LOCALE = "C.UTF-8"
_ENGINE_PINNED = (("LANG", _UTF8_LOCALE), ("LC_ALL", _UTF8_LOCALE), ("TZ", "UTC"))
_ENGINE_ENCODINGS = "-Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8"


def _stable_environment(backend: JoernBackend) -> dict[str, str]:
    """The keyed part of the engine environment: built from `backend._jvm_env()`, read now, starting nothing."""
    jvm = backend._jvm_env()
    stable = {name: jvm[name] for name in _ENGINE_PASSED if name in jvm}
    stable["JAVA_TOOL_OPTIONS"] = f"{stable.get('JAVA_TOOL_OPTIONS', '')} {_ENGINE_ENCODINGS}".strip()
    stable.update(_ENGINE_PINNED)
    return stable


def _engine_environment(backend: JoernBackend) -> tuple[dict[str, str], dict[str, str]]:
    """The environment of every engine process of one session: the keyed part and the unstable pair.

    The unstable pair is HOME, a new empty directory made here for the session (the caller removes it), and
    TMPDIR, where the scratch goes. Neither can change an answer in the shipped image: nothing is read from an empty
    HOME, and the scratch path reaches no rendered column, since a row counts only under the asked file's
    repository-relative path (`_about`). Outside the image the HOME half does not hold: the JVM takes `user.home`
    from the password file, not from this HOME (module docstring).
    """
    return _stable_environment(backend), {"HOME": tempfile.mkdtemp(prefix="ousast-home-"), "TMPDIR": tempfile.gettempdir()}


def _session_environment(backend: JoernBackend, ctx: Context) -> Callable[[], dict[str, str]]:
    """The meter's environment for one session, fixed when the session starts; its HOME goes when the change does."""
    stable, unstable = _engine_environment(backend)
    weakref.finalize(ctx, shutil.rmtree, unstable["HOME"], ignore_errors=True)
    handed = {**stable, **unstable}
    return lambda: dict(handed)


def _session_backend(meter: _EngineMeter) -> JoernBackend:
    """The backend of one session: every engine call through the meter, the producer's input policy, and no raw graph
    after a failed overlay step (module docstring, "A failed overlay step ends the session"; design.md, Amendment 18)."""
    return JoernBackend(
        runner=meter.runner,
        include_tests=_INCLUDE_TESTS,
        include_build_configs=_INCLUDE_BUILD_CONFIGS,
        falls_back_to_raw_graph=False,
    )


def _build_session(root: Path, ctx: Context, language: str) -> _EngineSession:
    """Build the head revision's graph for `language` once, through JoernBackend, with the instrument on.

    The graph is built from `_build_root` -- the export of the keyed commit for a clean checkout, the working tree
    otherwise -- and every engine process is handed the constructed environment (`_engine_environment`), but for
    the availability probe, which runs before the meter with this process's environment.
    """
    meter = _EngineMeter()
    session = _EngineSession(
        result=None,
        meter=meter,
        image_digest=(os.environ.get(shared.JOERN_IMAGE_ENV) or "").strip() or None,
        engine_version=shared._version_text(),
        source_bytes=0,
        graph_files=(),
        language=language,
    )
    backend = _session_backend(meter)
    # The availability probe (`joern --help`) runs with this process's environment, outside the meter: a no is
    # "engine_did_not_start", never stored, so its answer cannot reach a stored row (module docstring).
    if not backend.available():
        session.reason = "engine_did_not_start"
        return session
    try:
        root = session.build_root = _build_root(root, ctx)
    except _ExportRefused as error:
        session.reason = f"{shared._SOURCE_UNREADABLE}: {error}"
        return session
    # The injected runner skips the backend's own environment, so the meter hands on the constructed one: the
    # heap in `JAVA_TOOL_OPTIONS` reaches the forked worker JVM that the `-J` flag does not, and nothing else
    # of this process reaches any engine process.
    try:
        meter.environment = _session_environment(backend, ctx)
    except OSError as error:
        # The checkout was read; what failed is the engine's HOME under TMPDIR, so no engine process is started.
        session.reason = f"engine_did_not_start: no home directory for the engine ({type(error).__name__}: {error})"[:240]
        return session
    result = backend.build(root, language=language)
    if result is None:
        session.reason = _build_failure_reason(meter, backend)
        return session
    if not _carried_evidence_is_usable(session, result):
        return session
    session.startup_outcomes = len(meter.outcomes)
    session.result = result
    if result.cleanup is not None:
        # The scratch outlives the queries of this revision and no one else reclaims it; it goes
        # when the shared Context does, which is after the last row of the change is computed.
        weakref.finalize(ctx, result.cleanup)
    return session


def _engine_session(root: Path, ctx: Context, language: str) -> _EngineSession:
    """The session of the graph built for `language` (`_build_language`), started by the first row that needs it and kept
    on the shared Context, by build language, for the rest of the change (module docstring, "One graph per build
    language")."""
    sessions: dict[str, _EngineSession] = ctx.__dict__.setdefault(shared._ENGINE_KEY, {})
    if language not in sessions:
        sessions[language] = _build_session(root, ctx, language)
    return sessions[language]


def _row_session(ctx: Context, path: str) -> _EngineSession | None:
    """The session that answers a row of `path`, or None while no row started its build. Starts nothing.

    A row's record comes from this session only: its bytes, exit status and start-up are its own graph's, never those
    of another language's session of the same change.
    """
    sessions: dict[str, _EngineSession] = ctx.__dict__.get(shared._ENGINE_KEY) or {}
    return sessions.get(_asked_build(ctx, path))

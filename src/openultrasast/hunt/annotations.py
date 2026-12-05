"""The prover's trace and Joern's results as driver annotations: ordered text, or one stated cause.

Two producers of the dspy driver stage one (design.md, "Producer `trace`" and "Producer `joern`"):
the `trace` producer runs one `prove_change` per change and renders the changed function's traces as
ordered text; the `joern` producer builds the head revision's graph once per revision through
`JoernBackend` and asks, per changed function, the taint query with the `path` spec of the file's
language and the dominance query with the `access_control` spec. Each hands the driver either the
ordered text or one cause from the closed list of its own.

First check of task 2.1, run on 2026-12-03 with instrumented fixtures: the prover's
`coverage.unchecked_by_reason` is a counter over the whole change and its `degradations` name
files only with exception type names, so the two fields do not attribute a closed-list cause to
a location. A degradation that names the location's file and carries one of the prover's own
reasons ("language_unsupported", "no_facts", "framework_unrecognised") decides "language not
supported" or "no entry recognised"; every other location without a trace is recorded as "to be
read". "operation not recognised" and "call unresolved" have no reason vocabulary anywhere in
the prover's fields and stay unproducible from them; the gap is reported, not papered over with
an invented mapping.

The joern producer's causes, and what each one means:

* "no source-to-sink path" is the RESULT of a taint query that ran. It is only ever recorded over
  a graph whose own census lists the location's file, for a function the graph holds (see below),
  and from a taint answer that is a list closed by the engine's `operation_inventory_complete`
  marker, so a query about an input the engine never opened, or about a function it never
  resolved, cannot read as a clean result.
* "language not supported" is a failure: the file's language has no `path` taint spec and no
  `access_control` dominance spec, so there is no question to ask.
* "engine did not start" is the statement for every OTHER engine-side failure to deliver a usable
  run over the input: an engine that is not installed, one that exits nonzero, one whose census
  cannot be read, a graph that holds no file at all (zero source bytes), a graph whose census does
  not list the location's file, a build the backend refused by name, a source tree that could not
  be read, a function the graph does not hold, and an answer that cannot be read as one. The
  closed list has one statement for all of them and `provenance.joern.reason` names which one it
  was ("engine_did_not_start", "engine_exit_1", "no_source_bytes", "source_file_absent_from_graph",
  "engine_build_refused: <the backend's own words>", "source_unreadable: <what failed>",
  "taint_answer_not_a_list", "taint_inventory_missing", "taint_row_unlocated",
  "dominance_answer_not_a_list", "dominance_context_missing", "dominance_scope_empty",
  "dominance_function_unresolved", "dominance_row_unlocated", "engine_failure"). The two
  `_row_unlocated` reasons are a row in the asked file whose own line is missing or -1, so it
  cannot be placed inside or outside the asked span.

The contract: a row counts only if its own file and line lie in the asked span. Both scripts
answer about a superset of the question -- `filename.endsWith(file)` admits a twin file with the
same tail (`packages/x/src/index.ts` for `src/index.ts`, `webapp.py` for `app.py`), a name matches
every method of that name in the file, and an empty name asks about the whole file -- so the
producer never takes an answer as being about its question. The asked subject (`_Asked`) is the
innermost `function` or `anonymous` source span holding the location; the name sent to both
queries is that span's name for a `function` and empty for an `anonymous` one (a class method or
an arrow in TypeScript). One validator (`_about`) decides for both columns: the row's file must be
the asked file exactly (after `./` normalisation) and its line must lie in the span. A flow is
placed by its sink (`sinkFile`, `sinkLine`); a dominance row by its carrier call (`viaFile`,
`viaLine`) when `dominance.sc` filled them -- an operation of another module carried here by a
call the asked function writes -- and by the operation (`opFile`, `opLine`) otherwise. The census
is matched the same way: a file is in the graph only under its own path. Engine and source line
spans differ at the end (pysrc gave `get` 5-8 for a source span of 5-6), so spans are compared by
overlap or containment, never equality.

OPEN MAINTAINER QUESTION: the scope of a module-level location (no function or anonymous span
holds it). The interim rule is conservative: the subject is the file's lines outside every
function and anonymous span, so a module-level location takes only rows whose line lies there and
can never be credited with a function's flow. Whether a module-level change should instead own the
flows of the functions it defines or calls is for the maintainer to decide.

Whether the asked subject is in the graph is read from the dominance answer, which is asked
first and with `contextEvidence=true`: `dominance.sc` then appends a `context_summary` row and one
`context_method` row per method of each file it matched (or a `context_scope_empty` boundary),
after its operation rows, which the flag does not change. A dominance answer without the summary
row is unreadable. The subject is resolved (`_resolved`) only by a `context_method` row with the
asked file's exact path whose lines overlap the span: for a named span its `function` must be the
name, for an anonymous span its `startLine` must lie inside the span, and at module level any
method of the file will do. An operation row's `opMethod` is the script's attribution and resolves
nothing. An unresolved subject fails both columns. The taint flow query cannot say this itself: its
context rows exist only in the evidence-only mode (`taint.sc`, `evidenceS == "true"`), never in the
`trace` flow mode this producer asks, and its single-request form does not even declare the
`contextEvidence` parameter, so the backend drops it. Its own guard is the inventory marker the flow
mode always closes with; an answer without it was cut short.
* "engine timed out" is reserved for a timeout the instrument observed.

The reason names the failure that produced the row: the instrument keeps every invocation's
outcome in order, and a row is failed by the last failed invocation of its own work (the session's
build for a build failure, this row's two questions otherwise), never by an earlier row's. Any
outcome other than "ok" among this row's own invocations fails it, even when the backend still
handed back rows: a graph split into shards answers from the shards that ran, and an answer from
half a graph is not an answer about the subject.

The instrument (Requirement 2.4, 2.5, 2.6): every engine invocation goes through one metered
runner between `JoernBackend` and the process boundary, so the record holds the engine's exit
status, the start-up seconds (the once-per-revision work: the frontend build and the census that
proves the graph) apart from the query seconds (this row's taint and dominance questions), the
Joern version of the installation the backend invokes, and the source bytes read, measured as the
bytes of the files the graph's own census lists. The image digest comes from the environment
(`OUSAST_ENGINE_IMAGE_DIGEST`), set by whoever runs the driver inside the shipped image; E0 and E1
are the ones that refuse a Joern result carrying no digest. Zero source bytes or a nonzero engine
exit marks the annotation failed and puts the cause statement in place of the result, never an
empty column.

The metered runner is the backend's injected-runner path, which on its own neither isolates the
process group nor sets the JVM environment. So `_engine_call` is the real process edge and does
both itself, as the backend's uninstrumented path does: each command starts in its own process
group with the backend's own environment (`JAVA_TOOL_OPTIONS` carrying the heap, read by the
forked worker JVM that the `-J` flag never reaches), and on a timeout the whole group is killed
before the timeout is re-raised, so no JVM outlives the row that gave up on it. The kill is the
backend's SIGTERM-then-SIGKILL, followed by an unconditional SIGKILL to the group: the backend's
helper stops once the leader is reaped, and a child that ignores SIGTERM would outlive it.

This couples the module to two private names of `cpg/backend.py`, used as they are rather than
copied: `_terminate_group` (the group kill) and `JoernBackend._jvm_env` (the JVM environment). A
change to either there changes this producer's process edge; renaming either breaks the import or
the attribute lookup at once, which the unit tests of the process edge exercise.

Known gaps outside this task, reported rather than papered over:

* The closed list has no statement for "the dominance query ran and found no obligated operation
  in this function" -- the analogue of "no source-to-sink path" for the dominance column -- so that
  column carries an empty list, a clean answer, and the flows column still states its own cause.
* A flow's step text carries only the file's basename (`taint.sc`, `traced`), so a step of
  `packages/x/src/index.ts` reads `index.ts:main:4`. The producer places a flow by its sink's full
  path; the steps between source and sink are rendered as the engine printed them.

Every reason above maps to an existing statement of the closed list; none adds one.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import source
from ..cpg.backend import CpgResult, JoernBackend, _terminate_group, joern_version
from ..model.dominance import request_params as dominance_params
from ..model.specs import TaintSpec, dominance_specs, taint_specs
from ..model.taint import request_params as taint_params
from ..preprocess import detect_language
from .producers import Change, Context, Producer, _Absent
from .prover import ProverResult, prove_change

TRACE_VERSION = "1"
TRACE_COLUMNS = ("trace",)
TRACE_CAUSES = ("no entry recognised", "operation not recognised", "call unresolved", "language not supported")
TRACE_UNDECIDED = "to be read"
_CAUSE_BY_REASON = {
    "language_unsupported": "language not supported",
    "no_facts": "language not supported",
    "framework_unrecognised": "no entry recognised",
}
_PROVER_RESULT_KEY = "prover_result"

JOERN_VERSION = "1"
JOERN_COLUMNS = ("flows", "dominance")
JOERN_CAUSES = ("no source-to-sink path", "language not supported", "engine did not start", "engine timed out")
JOERN_IMAGE_ENV = "OUSAST_ENGINE_IMAGE_DIGEST"
_ENGINE_KEY = "joern_engine"
_QUERY_SCRIPTS = frozenset({"taint.sc", "dominance.sc"})


def _prover_change(change: Change, ctx: Context) -> Change:
    """The change the prover is asked about: its own files, or the Context's patch coordinates.

    `compute_rows` hands producers a change holding only the two revisions; the touched head
    lines are then taken from the patch the Context already computed, as the candidates walk
    takes them.
    """
    if "files" in change:
        return change
    files: dict[str, list[list[int]]] = {path: [list(span) for span in spans] for path, spans in ctx.hunks.items()}
    for path, removals in ctx.deletions.items():
        # A removal sits between head lines `after` and `after + 1`; both lines count as touched.
        files.setdefault(path, []).extend([max(after, 1), max(after, 1) + 1] for after in removals)
    return {
        "base": change["base"],
        "head": change["head"],
        "files": [{"path": path, "head_lines": spans} for path, spans in sorted(files.items())],
    }


def _prover_result(root: Path, change: Change, ctx: Context) -> ProverResult:
    """`prove_change` once per change, kept on the shared Context so nothing re-proves it."""
    if _PROVER_RESULT_KEY not in ctx.__dict__:
        ctx.__dict__[_PROVER_RESULT_KEY] = prove_change(root, _prover_change(change, ctx), ctx)
    result: ProverResult = ctx.__dict__[_PROVER_RESULT_KEY]
    return result


def _changed_function(path: str, line: int, ctx: Context) -> source.FunctionRange | None:
    """The innermost function of `path` containing `line`, selected as the source producer selects it."""
    spans = [span for span in ctx.ranges(path) if span.kind == "function" and span.start <= line <= span.end]
    return min(spans, key=lambda span: span.end - span.start) if spans else None


def _lies_in_changed_function(trace: Mapping[str, Any], span: source.FunctionRange) -> bool:
    """True when the trace's operation or one of its hops lies in the changed function.

    A trace record names functions without their files, so the last hop (the operation's
    function) matches by name and the operation's line by the changed function's span; an
    earlier hop matches by the line of the call it makes inside the span.
    """
    hops = trace.get("hops") or ()
    last = len(hops) - 1
    for index, hop in enumerate(hops):
        if hop.get("function") != span.name:
            continue
        line = trace.get("operation_line") if index == last else hop.get("call_line")
        if line is not None and span.start <= int(line) <= span.end:
            return True
    return False


def _show(value: Any) -> str:
    return "none" if value is None else str(value)


def _guard_line(guard: Mapping[str, Any]) -> str:
    labels = ("scope", "line", "relation", "effect")
    parts = [f"guard {_show(guard.get('kind'))}"]
    parts.extend(f"{label} {_show(guard.get(label))}" for label in labels)
    return "  " + " ".join(parts)


def _render_trace(trace: Mapping[str, Any]) -> str:
    """One trace as ordered text: the entry and boundary, the parameters, each hop with the guards
    before its call, the operation with its line and arguments, the guards required, those that
    dominate, and what is missing."""
    entry = f"entry {_show(trace.get('entry_kind'))} boundary {_show(trace.get('boundary'))} access {_show(trace.get('access'))}"
    lines = [entry]
    lines.extend(f"parameter {_show(name)}" for name in trace.get("parameters") or ())
    for index, hop in enumerate(trace.get("hops") or (), start=1):
        lines.append(f"hop {index} {_show(hop.get('function'))} call line {_show(hop.get('call_line'))}")
        lines.extend(_guard_line(guard) for guard in hop.get("guards_before_call") or ())
    operation = f"operation {_show(trace.get('operation_kind'))} {_show(trace.get('fact_id'))} line {_show(trace.get('operation_line'))}"
    lines.append(operation)
    lines.extend(f"  argument {_show(value)} origin {_show(origin)}" for value, origin in trace.get("arguments") or ())
    lines.append("requires " + (", ".join(_show(kind) for kind in trace.get("requires") or ()) or "none"))
    lines.append("dominating " + (", ".join(_show(kind) for kind in trace.get("dominating") or ()) or "none"))
    lines.append(f"missing {_show(trace.get('missing'))}")
    return "\n".join(lines)


def _select_cause(result: ProverResult, path: str) -> str:
    """One closed-list cause for a location without a trace, or the undecided statement.

    The two fields decide a cause only where a degradation names this location's file and
    carries one of the prover's own reasons; every other case is recorded as "to be read" and
    the gap is reported, not papered over (first check of task 2.1).
    """
    for degradation in result.degradations:
        reason = degradation.get("reason")
        if degradation.get("path") == path and isinstance(reason, str) and reason in _CAUSE_BY_REASON:
            return _CAUSE_BY_REASON[reason]
    return TRACE_UNDECIDED


def _trace(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """The trace texts of the changed function, or one cause statement in place of a result."""
    result = _prover_result(root, change, ctx)
    span = _changed_function(path, line, ctx)
    selected = [trace for trace in result.traces if span is not None and _lies_in_changed_function(trace, span)]
    if selected:
        return {"trace": [_render_trace(trace) for trace in selected]}
    return {"trace": _select_cause(result, path)}


def _trace_producer() -> Producer:
    """The `trace` producer in the existing producer form, plus the run time Requirement 2.4 records.

    The prover runs in-process, so there is no engine exit status apart from the ok/reason pair
    the existing provenance form already records.
    """
    columns = tuple(f"feature.trace.{name}" for name in TRACE_COLUMNS)
    provenance = (
        "provenance.trace.ok",
        "provenance.trace.reason",
        "provenance.trace.version",
        "provenance.trace.bytes_read",
        "provenance.trace.runtime_seconds",
    )

    def guarded(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
        result: dict[str, object] = dict.fromkeys(columns)
        reason: str | None = None
        before = set(ctx.texts)
        started = time.perf_counter()
        try:
            values = _trace(root, change, path, line, ctx)
            if set(values) != set(TRACE_COLUMNS):
                raise ValueError("producer output does not match its columns")
            result.update({f"feature.trace.{key}": value for key, value in values.items()})
        except Exception as error:
            reason = error.reason if isinstance(error, _Absent) else type(error).__name__
        runtime = time.perf_counter() - started
        bytes_read = sum(len(text.encode("utf-8")) for key, text in ctx.texts.items() if key not in before or key == path)
        if reason is None and bytes_read == 0:
            # Requirement 2.5: zero source bytes read is a failure, never an empty annotation.
            reason = "no_source_bytes"
        result.update(
            {
                "provenance.trace.ok": reason is None,
                "provenance.trace.reason": reason,
                "provenance.trace.version": TRACE_VERSION,
                "provenance.trace.bytes_read": bytes_read,
                "provenance.trace.runtime_seconds": runtime,
            }
        )
        return result

    return Producer("trace", TRACE_VERSION, columns + provenance, guarded)


TRACE = _trace_producer()


# --- The joern producer (design.md, "Producer `joern`") ------------------------------------------------------


def _engine_call(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    """The process edge: the one place a JVM is started. Tests replace it with a scripted engine.

    `joern` and `joern-parse` are shell scripts that start a JVM, and `joern --script` forks a second
    one; killing the script alone leaves both running with their heap. So the command gets its own
    process group, and on a timeout (or any interruption) the whole group is killed -- with the
    backend's own `_terminate_group` -- before the exception goes on. Reads `timeout`, `cwd` and
    `env` from the keyword arguments the backend's runner call passes; output is always captured
    as text.
    """
    process = subprocess.Popen(  # noqa: S603 -- the command is built by the backend, never from user input
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=kwargs.get("cwd"),
        env=kwargs.get("env"),
        start_new_session=True,  # its own process group, so the JVMs die with the script
    )
    try:
        stdout, stderr = process.communicate(timeout=kwargs.get("timeout"))
    except BaseException:
        _terminate_group(process)
        # `_terminate_group` returns once the leader is reaped, which can leave a child that
        # ignored SIGTERM running; the group id outlives its leader while any member lives.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise
    finally:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


class _EngineMeter:
    """Every engine invocation's outcome and wall time, classified as start-up or query.

    The meter is the runner handed to `JoernBackend`, so it sits between the backend and the
    process boundary: the backend calls `runner(command, ...)`, the meter delegates to
    `_engine_call` with the backend's JVM environment and records what came back. The outcomes
    are kept in order ("ok", "exit_<status>", "timeout"), so a row's failure is read from its own
    invocations, never from an earlier row's. A timeout is recorded and re-raised -- the backend
    turns it into no result, and the recorded outcome is what tells the producer which failure
    that was. Start-up is the once-per-revision work (the frontend build, the overlays, the census
    that proves the graph); query is the per-function taint and dominance work.
    """

    def __init__(self, environment: Callable[[], dict[str, str]] | None = None) -> None:
        self.environment = environment
        self.exit_status: int | None = None
        self.outcomes: list[str] = []
        self.startup_seconds = 0.0
        self.query_seconds = 0.0

    def runner(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if self.environment is not None and "env" not in kwargs:
            kwargs["env"] = self.environment()
        started = time.perf_counter()
        try:
            completed = _engine_call(command, **kwargs)
        except subprocess.TimeoutExpired:
            self.outcomes.append("timeout")
            raise
        finally:
            seconds = time.perf_counter() - started
            if _is_query(command):
                self.query_seconds += seconds
            else:
                self.startup_seconds += seconds
        self.outcomes.append("ok" if completed.returncode == 0 else f"exit_{completed.returncode}")
        self.exit_status = completed.returncode
        return completed


def _is_query(command: Sequence[str]) -> bool:
    """Is this invocation one of the per-function questions, rather than the session's start-up work?"""
    return any(str(part).rsplit("/", 1)[-1] in _QUERY_SCRIPTS for part in command)


def _failure_reason(meter: _EngineMeter, since: int = 0, refused: str = "") -> str:
    """Why the engine delivered nothing, from the instrument's account of the invocations since `since`.

    The last failed invocation of this piece of work decides: a timeout is named as one; a build
    the backend refused by name keeps the backend's own words (an interpreter that cannot read the
    tree exits nonzero, and "engine_exit_3" would hide what it said); otherwise the exit status.
    """
    failures = [outcome for outcome in meter.outcomes[since:] if outcome != "ok"]
    last = failures[-1] if failures else None
    if last == "timeout":
        return "engine_timeout"
    if refused:
        return f"engine_build_refused: {refused}"
    if last is not None:
        return f"engine_{last}"
    if not meter.outcomes:
        return "engine_did_not_start"
    return "engine_failure"


def _cause_statement(reason: str) -> str:
    """The closed-list statement a failure hands the driver in place of a result.

    Every engine-side failure to deliver a usable run over the input is stated as "engine did not
    start" -- the closed list has one statement for all of them -- and `provenance.joern.reason`
    names which one it was. Timeouts are the one engine failure the list names separately.
    """
    if reason == "language_unsupported":
        return "language not supported"
    if reason == "engine_timeout":
        return "engine timed out"
    return "engine did not start"


def _version_text() -> str | None:
    """The Joern version of the installation the backend will invoke, or None when there is none."""
    version = joern_version()
    return ".".join(str(part) for part in version) if version is not None else None


@dataclass
class _EngineSession:
    """One revision's engine work: the graph's query handle beside the instrument record."""

    result: CpgResult | None
    meter: _EngineMeter
    image_digest: str | None
    engine_version: str | None
    source_bytes: int
    graph_files: tuple[str, ...]
    reason: str | None = None


def _dominant_language(ctx: Context) -> str:
    """The build's declared language: the changed files' dominant one, as the model layer picks it."""
    counts: dict[str, int] = {}
    for path in (*ctx.hunks, *ctx.deletions):
        language = detect_language(ctx.root / path)
        if language != "unknown":
            counts[language] = counts.get(language, 0) + 1
    return max(counts, key=lambda name: (counts[name], name)) if counts else ""


def _graph_files(census: object) -> tuple[str, ...]:
    """The engine's own answer for which files it graphed: the census's file list."""
    if not isinstance(census, Mapping):
        return ()
    names = census.get("file_names")
    if not isinstance(names, Sequence) or isinstance(names, (str, bytes)):
        return ()
    return tuple(str(name) for name in names)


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


def _source_bytes(root: Path, files: Sequence[str]) -> int:
    """The bytes of the graph's own files, read back from the tree the engine was pointed at."""
    total = 0
    for name in files:
        candidate = Path(name.removeprefix("./"))
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            total += candidate.stat().st_size
        except OSError:
            # A name the engine reports that does not resolve to a readable file is not counted;
            # a graph whose names resolve to nothing reads as zero bytes and fails the annotation.
            continue
    return total


def _dispose(result: CpgResult) -> None:
    if result.cleanup is not None:
        result.cleanup()


def _build_session(root: Path, ctx: Context) -> _EngineSession:
    """Build the head revision's graph once, through JoernBackend, with the instrument on."""
    meter = _EngineMeter()
    session = _EngineSession(
        result=None,
        meter=meter,
        image_digest=(os.environ.get(JOERN_IMAGE_ENV) or "").strip() or None,
        engine_version=_version_text(),
        source_bytes=0,
        graph_files=(),
    )
    backend = JoernBackend(runner=meter.runner)
    # The injected runner skips the backend's own environment, so the meter hands it on: the heap
    # in `JAVA_TOOL_OPTIONS` reaches the forked worker JVM that the `-J` flag does not.
    meter.environment = backend._jvm_env
    if not backend.available():
        session.reason = "engine_did_not_start"
        return session
    result = backend.build(root, language=_dominant_language(ctx))
    if result is None:
        session.reason = _failure_reason(meter, refused=backend.last_failure)
        return session
    census = result.run("census", {})
    if census is None:
        _dispose(result)
        session.reason = _failure_reason(meter)
        return session
    files = _graph_files(census)
    if not files:
        # A graph the census cannot list is one the engine read nothing into: zero source bytes.
        _dispose(result)
        session.reason = "no_source_bytes"
        return session
    session.result = result
    session.graph_files = files
    session.source_bytes = _source_bytes(root, files)
    if result.cleanup is not None:
        # The scratch outlives the queries of this revision and no one else reclaims it; it goes
        # when the shared Context does, which is after the last row of the change is computed.
        weakref.finalize(ctx, result.cleanup)
    return session


def _engine_session(root: Path, ctx: Context) -> _EngineSession:
    """The head revision's engine session, built once per revision and kept on the shared Context."""
    if _ENGINE_KEY not in ctx.__dict__:
        ctx.__dict__[_ENGINE_KEY] = _build_session(root, ctx)
    session: _EngineSession = ctx.__dict__[_ENGINE_KEY]
    return session


_INVENTORY_DONE = "operation_inventory_complete"
_SCOPED_KINDS = ("function", "anonymous")


@dataclass(frozen=True)
class _Asked:
    """The subject of one row's two questions: a file, and the span of the changed code in it.

    `start` and `end` are the innermost `function` or `anonymous` source span holding the location;
    `name` is that span's name for a `function` and empty otherwise, and it is what both queries are
    sent. With no such span the location is module-level: `start` and `end` are None and `spans`
    lists every function and anonymous span of the file, whose lines are then outside the subject.
    """

    path: str
    name: str
    start: int | None
    end: int | None
    spans: tuple[tuple[int, int], ...] = ()


def _asked(path: str, line: int, ctx: Context) -> _Asked:
    """The asked subject of `path:line`, from the source's own ranges (the producer's question, not the engine's)."""
    scoped = [span for span in ctx.ranges(path) if span.kind in _SCOPED_KINDS]
    spans = tuple((span.start, span.end) for span in scoped)
    holding = [span for span in scoped if span.start <= line <= span.end]
    normalised = path.removeprefix("./")
    if not holding:
        return _Asked(normalised, "", None, None, spans)
    span = min(holding, key=lambda candidate: candidate.end - candidate.start)
    return _Asked(normalised, span.name if span.kind == "function" else "", span.start, span.end, spans)


def _line(value: object) -> int | None:
    """A row's line as an integer, or None when it carries none (missing, empty, unparsable or -1)."""
    if isinstance(value, bool):
        return None
    try:
        number = int(str(value).strip())
    except ValueError:
        return None
    return number if number >= 0 else None


def _about(asked: _Asked, file: object, line: object, column: str) -> bool:
    """Is this row about the asked subject? Its own file must be the asked file, its own line in the span.

    Both scripts answer about a superset of the question (`filename.endsWith(file)`, every method of
    the name, the whole file for an empty name), so every row is checked against the subject here. A
    row in the asked file that carries no line cannot be placed, and fails the row as `<column>_row_unlocated`.
    """
    if str(file or "").removeprefix("./") != asked.path:
        return False
    number = _line(line)
    if number is None:
        raise _Absent(f"{column}_row_unlocated")
    if asked.start is None or asked.end is None:
        return not any(start <= number <= end for start, end in asked.spans)
    return asked.start <= number <= asked.end


def _listed(rows: object, query: str) -> Sequence[object]:
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise _Absent(f"{query}_answer_not_a_list")
    return rows


def _taint_rows(rows: object) -> list[Mapping[str, object]]:
    """The taint answer's flow rows, or a failure when the payload is not a whole answer.

    The flow mode always closes its answer with the `operation_inventory_complete` marker, even
    when it enumerated nothing; an answer without it was cut short and cannot mean "no path". A row
    that names a `kind` is a separate export -- the operation inventory -- never a flow.
    """
    listed = _listed(rows, "taint")
    if not any(isinstance(row, Mapping) and row.get("kind") == _INVENTORY_DONE for row in listed):
        raise _Absent("taint_inventory_missing")
    return [row for row in listed if isinstance(row, Mapping) and "kind" not in row]


def _resolved(asked: _Asked, rows: Sequence[Mapping[str, object]]) -> None:
    """Fail unless the engine's context rows show the graph holds the asked subject, in the asked file.

    A `context_method` row counts only with the asked file's exact path and a `[startLine, endLine]`
    that overlaps the asked span (engine and source end lines differ, so never equality). For a named
    span its `function` must be the name; for an anonymous span its `startLine` must lie inside the
    span. At module level any method of the exact file will do. An operation row's `opMethod` is the
    script's attribution, not the graph's account of what it holds, and does not resolve anything.
    """
    methods = [row for row in rows if row.get("kind") == "context_method" and str(row.get("path", "")).removeprefix("./") == asked.path]
    if asked.start is None or asked.end is None:
        if methods:
            return
        raise _Absent("dominance_function_unresolved")
    for row in methods:
        start, end = _line(row.get("startLine")), _line(row.get("endLine"))
        if start is None or end is None or start > asked.end or end < asked.start:
            continue
        if asked.name and str(row.get("function", "")) == asked.name:
            return
        if not asked.name and asked.start <= start <= asked.end:
            return
    raise _Absent("dominance_function_unresolved")


def _dominance_rows(rows: object, asked: _Asked) -> list[Mapping[str, object]]:
    """The dominance answer's operation rows, or a failure when it does not answer about the asked subject.

    Asked with `contextEvidence=true`, the answer carries a `context_summary` row and one
    `context_method` row per method of the files the script matched; without the summary it cannot say
    whether the function was there. A `context_scope_empty` boundary says the file holds no method, and
    a subject no context row of its own file places (`_resolved`) is one the graph does not hold.
    """
    listed = _listed(rows, "dominance")
    mapped = [row for row in listed if isinstance(row, Mapping)]
    if not any(row.get("kind") == "context_summary" for row in mapped):
        raise _Absent("dominance_context_missing")
    if any(row.get("kind") == "context_boundary" and str(row.get("reason", "")).startswith("context_scope_empty") for row in mapped):
        raise _Absent("dominance_scope_empty")
    _resolved(asked, mapped)
    return [row for row in mapped if "kind" not in row]


def _texts(value: object) -> list[str]:
    """A list of strings from a query field: anything that is not a sequence of entries holds none."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return []
    return [str(item) for item in value]


def _sanitizers_on_path(steps: Sequence[str], spec: TaintSpec) -> tuple[str, ...]:
    """The spec's sanitizer calls that appear on the traced steps, in spec order.

    The engine's own test for a cleansing call is the name opening an argument list; the traced
    steps carry each node's code, so the same test decides which names the path passes through.
    """
    return tuple(name for name in spec.sanitizers if any(f"{name}(" in step for step in steps))


def _render_flow(flow: Mapping[str, object], spec: TaintSpec) -> str:
    """One flow as ordered text: the source, each step with its file and line, the sink, the
    sanitizers on the path, and whether the engine found the flow sanitized."""
    steps = _texts(flow.get("trace"))
    lines = [f"source {_show(flow.get('source'))} kind {_show(flow.get('sourceKind'))}"]
    lines.extend(f"step {index} {step}" for index, step in enumerate(steps, start=1))
    lines.append(
        f"sink {_show(flow.get('sink'))} file {_show(flow.get('sinkFile'))} "
        f"line {_show(flow.get('sinkLine'))} method {_show(flow.get('sinkMethod'))}"
    )
    sanitizers = _sanitizers_on_path(steps, spec)
    lines.append("sanitizers " + (", ".join(sanitizers) or "none"))
    lines.append(f"sanitized {'yes' if flow.get('sanitized') else 'no'}")
    return "\n".join(lines)


def _render_dominance(row: Mapping[str, object]) -> str:
    """One dominance answer as ordered text: the operation, each guard, and whether a guard
    discharges it -- the query's own answer, its `dominatingGuards` list."""
    guards = _texts(row.get("dominatingGuards"))
    lines = [
        f"operation {_show(row.get('operation'))} file {_show(row.get('opFile'))} "
        f"line {_show(row.get('opLine'))} method {_show(row.get('opMethod'))}"
    ]
    lines.extend(f"guard {guard}" for guard in guards)
    lines.append(f"guard dominates {'yes' if guards else 'no'}")
    return "\n".join(lines)


def _flows(rows: object, spec: TaintSpec, asked: _Asked) -> list[str] | str:
    """The asked subject's rendered flows: those whose sink lies in it, or the no-path statement."""
    kept = [row for row in _taint_rows(rows) if _about(asked, row.get("sinkFile"), row.get("sinkLine"), "taint")]
    if not kept:
        # A RESULT of a query that ran for a subject the graph resolved, over a graph whose census
        # lists this location's file, and answered with a list.
        return JOERN_CAUSES[0]
    return [_render_flow(row, spec) for row in kept]


def _dominance_site(row: Mapping[str, object]) -> tuple[object, object]:
    """Where a dominance row sits in the asked file: its carrier call when it has one, else the operation.

    `dominance.sc` (`rowFor`) fills `viaFile`/`viaLine` with the call that carried an operation of
    another module here, and leaves them empty for an operation the region's own file holds.
    """
    if str(row.get("viaLine") or "").strip():
        return row.get("viaFile"), row.get("viaLine")
    return row.get("opFile"), row.get("opLine")


def _dominance(rows: object, asked: _Asked) -> list[str]:
    """The asked subject's dominance answers; an empty list is a clean answer, not a failure."""
    kept = [row for row in _dominance_rows(rows, asked) if _about(asked, *_dominance_site(row), "dominance")]
    return [_render_dominance(row) for row in kept]


def _own_failure(meter: _EngineMeter, since: int) -> str | None:
    """The reason this row's own invocations failed, or None when every one of them came back "ok"."""
    if any(outcome != "ok" for outcome in meter.outcomes[since:]):
        return _failure_reason(meter, since)
    return None


def _joern(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """The flows and the dominance answer of the changed function, or one failure raised as its reason."""
    language = source.canonical_language(detect_language(ctx.root / path))
    taint_spec = taint_specs(language=language).get("path")
    dominance_spec = dominance_specs(language=language).get("access_control")
    if taint_spec is None or dominance_spec is None:
        raise _Absent("language_unsupported")
    session = _engine_session(root, ctx)
    if session.result is None:
        raise _Absent(session.reason or "engine_did_not_start")
    if session.source_bytes == 0:
        # Requirement 2.5, checked before anything else is believed: a graph whose own file names read
        # back as zero bytes is one the instrument cannot show was built from this tree.
        raise _Absent("no_source_bytes")
    if not _file_in_graph(path, session.graph_files, root):
        # The engine's own census says the graph never read this file, so no query about it can
        # mean anything; "no path" would read as a clean result over an input nobody opened.
        raise _Absent("source_file_absent_from_graph")
    asked = _asked(path, line, ctx)
    # Dominance first: its context rows are the engine's own account of whether the graph holds the
    # asked subject, and the taint flow query has no such account (module docstring).
    since = len(session.meter.outcomes)
    params = {**dominance_params(dominance_spec, function=asked.name, file=asked.path), "contextEvidence": "true"}
    answers = session.result.run("dominance", params)
    failed = _own_failure(session.meter, since)
    if answers is None or failed is not None:
        raise _Absent(failed or _failure_reason(session.meter, since))
    dominance = _dominance(answers, asked)
    since = len(session.meter.outcomes)
    rows = session.result.run("taint", taint_params(taint_spec, function=asked.name, file=asked.path, trace=True))
    failed = _own_failure(session.meter, since)
    if rows is None or failed is not None:
        raise _Absent(failed or _failure_reason(session.meter, since))
    return {"flows": _flows(rows, taint_spec, asked), "dominance": dominance}


def _joern_producer() -> Producer:
    """The `joern` producer in the existing producer form, plus the instrument Requirement 2.4 records.

    Start-up seconds are the session's once-per-revision engine work, so every row of a revision
    records the same start-up beside its own query seconds. The instrument columns are filled from
    the session the compute left on the Context even when the compute failed, because a failed run
    is exactly the one whose bytes, exit status and times have to be shown.
    """
    columns = tuple(f"feature.joern.{name}" for name in JOERN_COLUMNS)
    provenance = (
        "provenance.joern.ok",
        "provenance.joern.reason",
        "provenance.joern.version",
        "provenance.joern.bytes_read",
        "provenance.joern.image_digest",
        "provenance.joern.joern_version",
        "provenance.joern.exit_status",
        "provenance.joern.startup_seconds",
        "provenance.joern.query_seconds",
    )

    def guarded(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
        result: dict[str, object] = dict.fromkeys(columns)
        reason: str | None = None
        before = _query_seconds(ctx)
        try:
            values = _joern(root, change, path, line, ctx)
            if set(values) != set(JOERN_COLUMNS):
                raise ValueError("producer output does not match its columns")
            result.update({f"feature.joern.{key}": value for key, value in values.items()})
        except (subprocess.CalledProcessError, OSError) as error:
            # The checkout could not be read (git failing on the tree is the shape a mount the
            # container user cannot open takes): say so, not the exception's class name.
            reason = _unreadable_source(error)
        except Exception as error:
            reason = error.reason if isinstance(error, _Absent) else type(error).__name__
        session = ctx.__dict__.get(_ENGINE_KEY)
        meter = session.meter if session is not None else None
        bytes_read = session.source_bytes if session is not None else 0
        if reason is None and bytes_read == 0:
            # Requirement 2.5: zero source bytes read is a failure, never an empty annotation.
            reason = "no_source_bytes"
        if reason is not None:
            # The cause statement stands in place of the result in both columns: a failed annotation
            # is never empty, and never carries a result computed over an input it did not read.
            statement = _cause_statement(reason)
            result["feature.joern.flows"] = statement
            result["feature.joern.dominance"] = statement
        result.update(
            {
                "provenance.joern.ok": reason is None,
                "provenance.joern.reason": reason,
                "provenance.joern.version": JOERN_VERSION,
                "provenance.joern.bytes_read": bytes_read,
                "provenance.joern.image_digest": (os.environ.get(JOERN_IMAGE_ENV) or "").strip() or None,
                "provenance.joern.joern_version": _version_text(),
                "provenance.joern.exit_status": meter.exit_status if meter is not None else None,
                "provenance.joern.startup_seconds": round(meter.startup_seconds, 3) if meter is not None else 0.0,
                "provenance.joern.query_seconds": round((meter.query_seconds - before) if meter is not None else 0.0, 3),
            }
        )
        return result

    return Producer("joern", JOERN_VERSION, columns + provenance, guarded)


def _unreadable_source(error: subprocess.CalledProcessError | OSError) -> str:
    """The reason for a source tree the producer could not read, with what failed in its own words."""
    if isinstance(error, subprocess.CalledProcessError):
        stderr = error.stderr.decode("utf-8", "replace") if isinstance(error.stderr, bytes) else str(error.stderr or "")
        said = next((line.strip() for line in stderr.splitlines() if line.strip()), "")
        command = " ".join(str(part) for part in error.cmd[:1]) if isinstance(error.cmd, list) else str(error.cmd)
        detail = f"{command} exited {error.returncode}" + (f": {said[:160]}" if said else "")
    else:
        detail = f"{type(error).__name__}: {error}"[:200]
    return f"source_unreadable: {detail}"


def _query_seconds(ctx: Context) -> float:
    """The meter's query seconds at the start of this row, so the row records only its own questions."""
    session = ctx.__dict__.get(_ENGINE_KEY)
    return session.meter.query_seconds if session is not None else 0.0


JOERN = _joern_producer()

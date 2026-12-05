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
  a graph whose own census lists the location's file, so a query about an input the engine never
  opened cannot read as a clean result.
* "language not supported" is a failure: the file's language has no `path` taint spec and no
  `access_control` dominance spec, so there is no question to ask.
* "engine did not start" is the statement for every OTHER engine-side failure to deliver a usable
  run over the input: an engine that is not installed, one that exits nonzero, one whose census
  cannot be read, a graph that holds no file at all (zero source bytes), a graph whose census does
  not list the location's file. The closed list has one statement for all of them and
  `provenance.joern.reason` names which one it was ("engine_did_not_start", "engine_exit_1",
  "no_source_bytes", "source_file_absent_from_graph", "engine_failure").
* "engine timed out" is reserved for a timeout the instrument observed.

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

Two known gaps, reported rather than papered over. The closed list has no statement for "the
dominance query ran and found no obligated operation in this function" -- the analogue of "no
source-to-sink path" for the dominance column -- so that column carries an empty list, a clean
answer, and the flows column still states its own cause. And the metered runner is the backend's
injected-runner path, which passes the process environment through unchanged: the `-J` heap flag
still travels on the command line, but `JAVA_TOOL_OPTIONS` is not added the way the uninstrumented
path adds it.
"""

from __future__ import annotations

import os
import subprocess
import time
import weakref
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import source
from ..cpg.backend import CpgResult, JoernBackend, joern_version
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
    """The process edge: the one place a JVM is started. Tests replace it with a scripted engine."""
    return subprocess.run(command, **kwargs)


class _EngineMeter:
    """Every engine invocation's exit status and wall time, classified as start-up or query.

    The meter is the runner handed to `JoernBackend`, so it sits between the backend and the
    process boundary: the backend calls `runner(command, ...)`, the meter delegates to
    `_engine_call` and records what came back. A timeout is recorded and re-raised -- the backend
    turns it into no result, and the meter's flag is what tells the producer which failure that
    was. Start-up is the once-per-revision work (the frontend build, the overlays, the census that
    proves the graph); query is the per-function taint and dominance work.
    """

    def __init__(self) -> None:
        self.exit_status: int | None = None
        self.nonzero_exit: int | None = None
        self.timed_out = False
        self.startup_seconds = 0.0
        self.query_seconds = 0.0

    def runner(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        started = time.perf_counter()
        try:
            completed = _engine_call(command, **kwargs)
        except subprocess.TimeoutExpired:
            self.timed_out = True
            raise
        finally:
            seconds = time.perf_counter() - started
            if _is_query(command):
                self.query_seconds += seconds
            else:
                self.startup_seconds += seconds
        if completed.returncode != 0 and self.nonzero_exit is None:
            self.nonzero_exit = completed.returncode
        self.exit_status = completed.returncode
        return completed


def _is_query(command: Sequence[str]) -> bool:
    """Is this invocation one of the per-function questions, rather than the session's start-up work?"""
    return any(str(part).rsplit("/", 1)[-1] in _QUERY_SCRIPTS for part in command)


def _failure_reason(meter: _EngineMeter) -> str:
    """Why the engine delivered nothing, from the instrument's own account of its invocations."""
    if meter.timed_out:
        return "engine_timeout"
    if meter.nonzero_exit is not None:
        return f"engine_exit_{meter.nonzero_exit}"
    if meter.exit_status is None:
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


def _same_file(graph_name: str, path: str) -> bool:
    left = graph_name.removeprefix("./")
    right = path.removeprefix("./")
    return left == right or left.endswith("/" + right) or right.endswith("/" + left)


def _file_in_graph(path: str, files: Sequence[str]) -> bool:
    return any(_same_file(name, path) for name in files)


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
    if not backend.available():
        session.reason = "engine_did_not_start"
        return session
    result = backend.build(root, language=_dominant_language(ctx))
    if result is None:
        session.reason = _failure_reason(meter)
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


def _answer_rows(rows: object) -> list[Mapping[str, object]]:
    """The query's answer rows: a non-list (an upstream engine failure) holds none, and a row that
    names a `kind` is a separate export -- the operation inventory -- never a flow or an answer."""
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        return []
    return [row for row in rows if isinstance(row, Mapping) and "kind" not in row]


def _in_scope(row: Mapping[str, object], function: str) -> bool:
    """Is this sink inside the asked-about function, counting closures nested within it?

    The query decides containment by line range and reports it; a row that carries no flag falls
    back to the method-name comparison, the rule `model.taint` applies to the same rows.
    """
    flag = row.get("inLabeledScope")
    if isinstance(flag, bool):
        return flag
    return str(row.get("sinkMethod", "")) == function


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


def _flows(rows: object, spec: TaintSpec, function: str) -> list[str] | str:
    """The changed function's rendered flows, or the no-path statement when the query found none."""
    kept = [row for row in _answer_rows(rows) if not function or _in_scope(row, function)]
    if not kept:
        # A RESULT of a query that ran, over a graph whose census lists this location's file.
        return JOERN_CAUSES[0]
    return [_render_flow(row, spec) for row in kept]


def _dominance(rows: object, function: str) -> list[str]:
    """The changed function's dominance answers; an empty list is a clean answer, not a failure."""
    kept = [row for row in _answer_rows(rows) if not function or str(row.get("opMethod", "")) == function]
    return [_render_dominance(row) for row in kept]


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
    if not _file_in_graph(path, session.graph_files):
        # The engine's own census says the graph never read this file, so no query about it can
        # mean anything; "no path" would read as a clean result over an input nobody opened.
        raise _Absent("source_file_absent_from_graph")
    span = _changed_function(path, line, ctx)
    function = span.name if span is not None else ""
    rows = session.result.run("taint", taint_params(taint_spec, function=function, file=path, trace=True))
    if rows is None:
        raise _Absent(_failure_reason(session.meter))
    flows = _flows(rows, taint_spec, function)
    answers = session.result.run("dominance", dominance_params(dominance_spec, function=function, file=path))
    if answers is None:
        raise _Absent(_failure_reason(session.meter))
    return {"flows": flows, "dominance": _dominance(answers, function)}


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
        except Exception as error:
            reason = error.reason if isinstance(error, _Absent) else type(error).__name__
        session = ctx.__dict__.get(_ENGINE_KEY)
        meter = session.meter if session is not None else None
        bytes_read = session.source_bytes if session is not None else 0
        if reason is None and bytes_read == 0:
            # Requirement 2.5: zero source bytes read is a failure, never an empty annotation.
            reason = "no_source_bytes"
        if reason is not None and result["feature.joern.flows"] is None:
            # The cause statement stands in place of the result; a failed annotation is never empty.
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


def _query_seconds(ctx: Context) -> float:
    """The meter's query seconds at the start of this row, so the row records only its own questions."""
    session = ctx.__dict__.get(_ENGINE_KEY)
    return session.meter.query_seconds if session is not None else 0.0


JOERN = _joern_producer()

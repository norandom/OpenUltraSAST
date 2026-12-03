"""The prover's trace as a driver annotation: ordered trace text, or one stated cause.

The `trace` producer of the dspy driver stage one (design.md, "Producer `trace`"): one
`prove_change` per change, the traces of the changed function rendered as ordered text, or one
cause from the closed list below.

First check of task 2.1, run on 2026-12-03 with instrumented fixtures: the prover's
`coverage.unchecked_by_reason` is a counter over the whole change and its `degradations` name
files only with exception type names, so the two fields do not attribute a closed-list cause to
a location. A degradation that names the location's file and carries one of the prover's own
reasons ("language_unsupported", "no_facts", "framework_unrecognised") decides "language not
supported" or "no entry recognised"; every other location without a trace is recorded as "to be
read". "operation not recognised" and "call unresolved" have no reason vocabulary anywhere in
the prover's fields and stay unproducible from them; the gap is reported, not papered over with
an invented mapping.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import source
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

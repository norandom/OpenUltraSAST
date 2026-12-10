"""The prover's trace as a driver annotation: ordered text, or one stated cause (design.md, "Producer `trace`").

The `trace` producer runs one `prove_change` per change and renders the changed function's traces as ordered text,
or hands the driver one cause from its closed list.

Task 2.1 found that the prover kept its reasons only in whole-change counts, so every location without a trace read
"to be read". Since task 4.4 (c) the prover also keeps two facts with their location (`ProverResult.location_reasons`):
a file it could not read into IR, with the reason, and a touched function with a call bound to no single target whose
name names a declaration holding an operation, with the function's first and last line. The producer states positive
facts only (design.md Amendment 21): "language not supported" where the prover names its own failure on the file, else
"call unresolved" for the asked function, else "to be read". Whatever the prover merely failed to find (an entry, an
operation) reads "to be read". A function's record is taken by the row whose function has its lines, never by name: a
row names a function by its declarator and the prover by its parser, and in JavaScript and TypeScript the two differ.
The prover locates no function whose name or lines another function of its file shares (design.md Amendment 20).

A trace counts for the asked function only when the hop in that function is in the asked file and has the asked
function's exact source span: the prover records each hop as `(path, start_line, end_line)` in
`ProverResult.trace_nodes`. A function that merely shares a name or lines is not this function.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ... import source
from ..producers import Change, Context, Producer, _Absent
from ..prover import ProverResult, prove_change

TRACE_VERSION = "2"  # 2: "call unresolved" per function, by its lines, and only traces of the asked file (task 4.4 (c))
TRACE_COLUMNS = ("trace",)
TRACE_CAUSES = ("no entry recognised", "operation not recognised", "call unresolved", "language not supported")
TRACE_UNDECIDED = "to be read"
# The prover's reason words, each mapped to one statement of the closed list; a reason missing here has none. Only
# positive facts are stated (design.md Amendment 21): the prover's own failure on the file, and a call it read and
# could not bind. "no entry recognised" and "operation not recognised" stay in the closed list as words, but no reason
# maps to them: an unreached function, an unrecognised framework or a function without an operation is only what the
# prover failed to find, and reads "to be read".
_CAUSE_BY_REASON = {
    "language_unsupported": "language not supported",
    "no_facts": "language not supported",
    "call_unresolved": "call unresolved",
}
# One cause per location: the prover's failure on the file comes before a call in it.
_CAUSE_ORDER = ("language not supported", "call unresolved")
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


def _lies_in_changed_function(
    trace: Mapping[str, Any],
    span: source.FunctionRange,
    ctx: Context,
    node: tuple[str, int, int] | None = None,
    nodes: Sequence[tuple[str, int, int]] = (),
) -> bool:
    """True when the trace's operation or one of its hops lies in the changed function.

    A result built by hand without nodes matches by name, as before task 4.4. A prover result identifies the hop by
    its file and exact function span. In both cases an earlier hop's call line, or the final hop's operation line,
    must also lie in the asked span.
    """
    hops = trace.get("hops") or ()
    last = len(hops) - 1
    for index, hop in enumerate(hops):
        if node is None:
            if hop.get("function") != span.name:
                continue
        elif index >= len(nodes) or nodes[index] != node or not _hop_is_unique(hop, nodes[index], ctx):
            continue
        line = trace.get("operation_line") if index == last else hop.get("call_line")
        if line is not None and span.start <= int(line) <= span.end:
            return True
    return False


def _hop_is_unique(hop: Mapping[str, Any], node: tuple[str, int, int], ctx: Context) -> bool:
    """True when the hop's parser name and source span each identify one function in its file."""
    path, start, end = node
    functions = ctx.ir(path).functions
    name = hop.get("function")
    names = sum(function.name == name for function in functions)
    lines = sum(function.name != "<module>" and (function.start_line, function.end_line) == (start, end) for function in functions)
    return names == lines == 1


def _selected_traces(result: ProverResult, path: str, span: source.FunctionRange, ctx: Context) -> list[Mapping[str, Any]]:
    """The traces of the changed function of the asked file.

    `prove_change` gives every trace its nodes (tested); a result built by hand without them is matched by name and
    line alone, as before task 4.4.
    """
    if len(result.trace_nodes) != len(result.traces):
        return [trace for trace in result.traces if _lies_in_changed_function(trace, span, ctx)]
    node = (path, span.start, span.end)
    pairs = zip(result.traces, result.trace_nodes, strict=True)
    return [trace for trace, nodes in pairs if _lies_in_changed_function(trace, span, ctx, node, nodes)]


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


def _about(record: Mapping[str, Any], path: str, span: source.FunctionRange | None) -> bool:
    """True when a record of the prover is about the asked location: its file is the asked file, the same string, and
    it names no function (a reason for the whole file) or a function whose first and last line are the asked span's.

    Names are not compared: a row names a function by its declarator and the prover's IR by its parser, and in
    JavaScript and TypeScript the two differ (`exports.load = function realName`, an arrow named after its parameter).
    The span and the IR function come from one parse of the same text (`source.ranges_from_ir`), so one function has
    one pair of lines. A record without lines, or with lines that are not exactly the span's, is not taken.
    """
    if record.get("path") != path:
        return False
    if record.get("function") is None:
        return True
    return span is not None and (record.get("start_line"), record.get("end_line")) == (span.start, span.end)


def _select_cause(result: ProverResult, path: str, span: source.FunctionRange | None) -> str:
    """One closed-list cause for a location without a trace, or the undecided statement.

    The prover's reasons about the asked location (`_about`) are read from `location_reasons` and from `degradations`
    (where an exception names a file); the first in `_CAUSE_ORDER` wins. With no function at the location only the
    file's reasons apply. Anything else is "to be read".
    """
    records = (*result.location_reasons, *result.degradations)
    reasons = {record.get("reason") for record in records if _about(record, path, span)}
    causes = {_CAUSE_BY_REASON[reason] for reason in reasons if isinstance(reason, str) and reason in _CAUSE_BY_REASON}
    return min(causes, key=_CAUSE_ORDER.index) if causes else TRACE_UNDECIDED


def _trace(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """The trace texts of the changed function, or one cause statement in place of a result."""
    result = _prover_result(root, change, ctx)
    span = _changed_function(path, line, ctx)
    selected = _selected_traces(result, path, span, ctx) if span is not None else []
    if selected:
        return {"trace": [_render_trace(trace) for trace in selected]}
    return {"trace": _select_cause(result, path, span)}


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

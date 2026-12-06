"""Reading the engine's answers: which rows are about the asked subject, and their rendering as ordered text.

The contract: a row counts only if its own file and line lie in the asked span. Both scripts
answer about a superset of the question -- `filename.endsWith(file)` admits a twin file with the
same tail (`packages/x/src/index.ts` for `src/index.ts`, `webapp.py` for `app.py`), a name matches
every method of that name in the file, and an empty name asks about the whole file -- so the
producer never takes an answer as being about its question. The asked subject (`_Asked`) is the
`function` or `anonymous` source span of the function whose decorators hold the location, else the
innermost such span holding it; the name sent to both queries is that span's name for a `function`
and empty for an `anonymous` one (a class method or an arrow in TypeScript). One validator
(`_about`) decides for both columns: the row's file must be the asked file exactly (after `./`
normalisation) and its line must lie in the span. A flow is placed by its sink (`sinkFile`,
`sinkLine`); a dominance row by its carrier call (`viaFile`, `viaLine`) when `dominance.sc` filled
them -- an operation of another module carried here by a call the asked function writes -- and by
the operation (`opFile`, `opLine`) otherwise. The census is matched the same way: a file is in the
graph only under its own path. Engine and source line spans differ at the end (pysrc gave `get` 5-8
for a source span of 5-6), so spans are compared by overlap or containment, never equality.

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
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...model.specs import TaintSpec
from ..producers import _Absent
from . import shared
from .asked_subject import _Asked
from .trace_producer import _show

_INVENTORY_DONE = "operation_inventory_complete"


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
    when it enumerated nothing (`taint.sc`, `rowsFor`); an answer without it cannot mean "no path".
    It cannot be a cut-short answer either: this producer's backend has no execution budget, so no
    session transport and no deadline, and the single-request script prints its whole answer as one
    JSON line between the fences. A killed or timed-out query comes back as no answer at all
    (`JoernBackend.query`, `extract_payload`), so a list without the marker is the whole answer of a
    script that did not close it, the same on every run of that script and those parameters. A row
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
    span, or among the subject's decorators (`[head, start)`): Joern starts a decorated TypeScript
    method or accessor at its first decorator (measured in the image, 2026-12-06: `read` 5-11 for a
    method named on line 9). The overlap still holds such a row to the method's own lines, so an arrow
    written inside a decorator's arguments, which ends before the method starts, never resolves it.
    At module level any method of the exact file will do. An operation row's `opMethod` is the
    script's attribution, not the graph's account of what it holds, and does not resolve anything.
    """
    methods = [row for row in rows if row.get("kind") == "context_method" and str(row.get("path", "")).removeprefix("./") == asked.path]
    if asked.start is None or asked.end is None:
        if methods:
            return
        raise _Absent("dominance_function_unresolved")
    first = asked.start if asked.head is None else min(asked.head, asked.start)
    for row in methods:
        start, end = _line(row.get("startLine")), _line(row.get("endLine"))
        if start is None or end is None or start > asked.end or end < asked.start:
            continue
        if asked.name and str(row.get("function", "")) == asked.name:
            return
        if not asked.name and first <= start <= asked.end:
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
        return shared.JOERN_CAUSES[0]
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

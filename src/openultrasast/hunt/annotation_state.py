"""The state of a driver annotation of one function: present, empty, failed or masked (design.md, Amendment 15).

One rule, read by E0 (`benchmarks/driver/e0.py`) and by the pages of a run (task 3.4), which receive the state and
never decide it again. It reads one table row and one producer's columns, and nothing else.

* masked: the row holds none of the producer's feature columns. The arm's mask dropped them, or the arm did not run
  the producer (design.md, Amendment 12). E0 masks nothing.
* failed: the producer delivered no result. Its provenance is not ok; or it read zero source bytes (Requirement 2.5:
  a zero is a failure, never an empty answer); or a cause statement stands where the result would be, other than the
  engine's own answer that it found nothing; or the columns hold a shape no result has.
* empty: the producer ran and its answer is that it found nothing. For Joern, "no source-to-sink path" beside an
  empty dominance list; for the prover, a trace list with no trace in it. Empty does not cover the function.
* present: an answer. At least one rendered flow or dominance answer of Joern, at least one rendered trace.

The prover's trace producer hands a cause statement in place of a trace with ok provenance ("no entry recognised",
..., "to be read"). Each is counted failed, not empty: the prover's two fields do not say whether it ran over the
function and found nothing, or could not see it (task 2.1, first check), and a zero that cannot be told from a
clean answer is read as a failure. The trace producer emits no empty trace, so empty arises only from Joern
(Amendment 16). A Joern failure keeps its closed-list statement and its recorded reason apart, so a report can group
by the reason (design.md, Amendment 11).

Whether an annotation covers its function depends on the family (`covers`, design.md, Amendment 16): for access
control any present annotation does; for path only a source-to-sink flow does. A Joern answer with a dominance answer
and no flow is still present, and a page reads it so.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .annotations import JOERN_CAUSES, JOERN_COLUMNS, TRACE_COLUMNS

PRESENT = "present"
EMPTY = "empty"
FAILED = "failed"
MASKED = "masked"
STATES = (PRESENT, EMPTY, FAILED, MASKED)
PRODUCERS = ("trace", "joern")
COVERAGE_FAMILIES = ("access_control", "path")
_COLUMNS = {"trace": TRACE_COLUMNS, "joern": JOERN_COLUMNS}
_NO_PATH = JOERN_CAUSES[0]
_NO_BYTES = "no source bytes read"
_SHAPE = "the annotation has a shape no result has"
_MISSING_COLUMN = "a column of the annotation is missing"
_NOT_LABELLED = "no row of this change is the labelled function"
# Of the rows of one labelled function, the one that decides: an answer covers it; a failure is never hidden behind
# an empty row; an empty row before a masked one.
_PRECEDENCE = (PRESENT, FAILED, EMPTY, MASKED)


@dataclass(frozen=True)
class AnnotationState:
    """One annotation's state; for a state other than present, what stood in place of a result and why.

    `statement` is the closed-list statement the producer gave (or this module's words: no bytes read, a missing
    column, a shape no result has; "no source-to-sink path; dominance: none" and "no trace" for empty); `reason` is
    the producer's recorded reason (`provenance.<producer>.reason`), when it gave one.
    """

    state: str
    statement: str | None = None
    reason: str | None = None


def _texts(value: object) -> list[str] | None:
    """The value as a list of strings, or None when it is not one."""
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return None


def _answered(texts: list[str] | None) -> bool:
    return texts is not None and any(text.strip() for text in texts)


def _joern(flows: object, dominance: object) -> AnnotationState:
    flow_texts, dominance_texts = _texts(flows), _texts(dominance)
    if dominance_texts is None or not (flows == _NO_PATH or _answered(flow_texts)):
        if isinstance(flows, str) and flows != _NO_PATH:
            return AnnotationState(FAILED, flows)
        return AnnotationState(FAILED, _SHAPE)
    if any(not text.strip() for text in [*(flow_texts or []), *dominance_texts]):
        return AnnotationState(FAILED, _SHAPE)
    if flows == _NO_PATH and not dominance_texts:
        return AnnotationState(EMPTY, f"{_NO_PATH}; dominance: none")
    return AnnotationState(PRESENT)


def _trace(value: object) -> AnnotationState:
    if isinstance(value, str):
        return AnnotationState(FAILED, value)
    texts = _texts(value)
    if texts is None:
        return AnnotationState(FAILED, _SHAPE)
    return AnnotationState(PRESENT) if _answered(texts) else AnnotationState(EMPTY, "no trace")


def annotation_state(row: Mapping[str, Any], producer: str) -> AnnotationState:
    """The state of `producer`'s annotation in one table row (module docstring)."""
    if producer not in _COLUMNS:
        raise ValueError(f"no annotation state for producer {producer!r}; it is one of {', '.join(PRODUCERS)}")
    columns = [f"feature.{producer}.{name}" for name in _COLUMNS[producer]]
    present = [column for column in columns if column in row]
    if not present:
        return AnnotationState(MASKED)
    reason = row.get(f"provenance.{producer}.reason")
    reason = reason if isinstance(reason, str) else None
    if row.get(f"provenance.{producer}.ok") is not True:
        statement = next((row[column] for column in present if isinstance(row[column], str)), None)
        return AnnotationState(FAILED, statement, reason)
    bytes_read = row.get(f"provenance.{producer}.bytes_read")
    if isinstance(bytes_read, bool) or not isinstance(bytes_read, int) or bytes_read <= 0:
        return AnnotationState(FAILED, _NO_BYTES, reason)
    if len(present) != len(columns):
        return AnnotationState(FAILED, _MISSING_COLUMN, reason)
    if producer == "joern":
        return _joern(row[columns[0]], row[columns[1]])
    return _trace(row[columns[0]])


def labelled_state(rows: Iterable[Mapping[str, Any]], producer: str) -> AnnotationState:
    """The state of `producer`'s annotation of the labelled function: over the rows labelled 1, the one that decides.

    An answer on any row of the function covers it; otherwise a failure, then an empty answer, then a mask. A change
    with no row labelled 1 has no annotation of its labelled function: failed, and said so.
    """
    states = [annotation_state(row, producer) for row in rows if row.get("label") == 1]
    if not states:
        return AnnotationState(FAILED, _NOT_LABELLED)
    return min(states, key=lambda found: _PRECEDENCE.index(found.state))


def covers(row: Mapping[str, Any], producer: str, family: str) -> bool:
    """Does `producer`'s annotation in one row cover the row's function for an example of `family`? (Amendment 16)

    Access control: a present annotation, a trace, or a Joern dominance answer or flow. Path: a source-to-sink flow
    only. The Joern producer keeps only the flows whose sink lies in the row's function (`engine_answers._flows`), so a
    rendered flow in the row's flows column is one that reaches it; a dominance answer without one, or a trace, does
    not cover a path example. The state is not changed by this rule.
    """
    if family not in COVERAGE_FAMILIES:
        raise ValueError(f"no coverage rule for family {family!r}; it is one of {', '.join(COVERAGE_FAMILIES)}")
    if annotation_state(row, producer).state != PRESENT:
        return False
    if family == "access_control":
        return True
    return producer == "joern" and _answered(_texts(row.get("feature.joern.flows")))

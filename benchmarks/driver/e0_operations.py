"""The operation each covering annotation names (design.md, Amendment 18; tasks.md 4.4 (d)).

E0 counts an example covered when an annotation of its labelled function covers it (`annotation_state.covers`). That
says nothing of whether the annotation is about the vulnerable operation: in the first run the two covered access-
control examples were covered by annotations of other operations. So E0's report prints, per vulnerable example and
producer, what each covering annotation names, read from the rendered answer the driver would be handed:

* Joern: a dominance answer's first line, `operation <call> file <path> line <n> method <name>`; a flow's sink line,
  `sink <call> file <path> line <n> method <name>`. For the path family only the flows are read, since only a flow
  covers a path example.
* Trace: the trace's `operation <kind> <fact> line <n>` line, with the function of its last hop, the one the operation
  lies in (a trace names functions without their files).

A text of another shape is kept whole on one line, so a change of the rendering is seen, never dropped.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from openultrasast.hunt.annotation_state import PRODUCERS, covers

FLOW_FAMILY = "path"


def _one_line(text: str) -> str:
    return " / ".join(line.strip() for line in text.strip().splitlines() if line.strip())


def _texts(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str) and item.strip()] if isinstance(value, list) else []


def _line(text: str, word: str) -> str | None:
    return next((line.strip() for line in text.splitlines() if line.strip().startswith(f"{word} ")), None)


def _trace_operation(text: str) -> str:
    operation = _line(text, "operation")
    if operation is None:
        return _one_line(text)
    hops = [line.split() for line in text.splitlines() if line.startswith("hop ")]
    return f"{operation} (last hop {hops[-1][2]})" if hops and len(hops[-1]) > 2 else operation


def _joern_operations(row: Mapping[str, Any], family: str) -> list[str]:
    dominance = [] if family == FLOW_FAMILY else _texts(row.get("feature.joern.dominance"))
    found = [_line(text, "operation") or _one_line(text) for text in dominance]
    return found + [_line(text, "sink") or _one_line(text) for text in _texts(row.get("feature.joern.flows"))]


def named(row: Mapping[str, Any], producer: str, family: str) -> list[str]:
    """The operations `producer`'s annotation in one row names, each once, when it covers the row's function for
    `family`."""
    if not covers(row, producer, family):
        return []
    if producer == "joern":
        return list(dict.fromkeys(_joern_operations(row, family)))
    return list(dict.fromkeys(_trace_operation(text) for text in _texts(row.get(f"feature.{producer}.trace"))))


def covering(rows: Sequence[Mapping[str, Any]], family: str) -> dict[str, list[str]]:
    """Per producer, the operations its covering annotations of the labelled function name, each once, in row order."""
    labelled = [row for row in rows if row.get("label") == 1]
    return {producer: list(dict.fromkeys(text for row in labelled for text in named(row, producer, family))) for producer in PRODUCERS}

"""Whether a covered path example's fixing revision still receives a flow (design.md, Amendment 19; tasks.md 4.4 (d)).

The hunter's Joern producer counts every parameter of a recognised route handler as a source and models no path
sanitizer, so a covered path example says only that a handler parameter or a request accessor reaches a listed file
sink in the labelled function, not that the flow is the defect. E0 therefore asks the same question of the fixing
revision: after a path example is measured at its head and found covered, the same change is measured at the book's
fixing revision, with the same producers and the same cache, about the labelled file and function there.

* The change at the fix is built from the book's own fields: for a vulnerability the book's `base` is the fixing
  revision and its `head` the vulnerable parent, so the push at the fix runs from `head` to `base`. No revision is
  invented: a change without both reads "not measured: no fixing revision".
* The labelled function at the fix is the function of the same name in the same place among its namesakes, read with
  the parser of `e0_change.decorator_decision`; when the parser does not place it, the check is not measured.
* The reading (`decision`): "yes" with the sink line of each flow that reaches the labelled function; "no" when every
  labelled row's Joern annotation is present without a flow or empty; "not measured: <why>" when a labelled row failed,
  no row is the labelled function, or the check could not be made.

This is a side reading. Its failure never changes the example's coverage and never makes the run exit 3. It keeps its
own rows, sessions, times and annotation digest, and leaves the change's annotation digest as the head rows give it;
its sessions and engine processes are counted with the run's, and `e0_compare` compares its rows like any other.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.driver import e0_change, e0_operations
from benchmarks.driver.e0_report import FIX_UNIT, covered_by, reason_code
from openultrasast import source
from openultrasast.hunt.annotation_state import EMPTY, PRESENT, annotation_state
from openultrasast.hunt.producers import Producer, compute_rows
from openultrasast.hunt.table import FeatureTable
from openultrasast.preprocess import LANGUAGE_BY_EXTENSION

FLOW_FAMILY = "path"
FIX_RULE = (
    "the same change measured at the book's fixing revision (its base; the push runs from the vulnerable head, its "
    "parent) with the same producers and cache, asked about the labelled function there: the function of the same name "
    "in the same place among its namesakes. yes: a flow reaches it, with the flow's sink line; no: every labelled row "
    "is present without a flow or empty; not measured: a labelled row failed or the check could not be made"
)
_KEYS = ("case_id", "repo", "kind", "family", "language")


class NotPlaced(ValueError):
    """The change cannot be asked at its fixing revision: the message says why."""


def applies(entry: Mapping[str, Any]) -> bool:
    """Is the change a path example its head measured and found covered? Only those get the check."""
    measured = entry.get("kind") == "vulnerability" and "failure" not in entry and "labelled" in entry
    return measured and entry.get("family") == FLOW_FAMILY and bool(covered_by(entry))


def _language(path: str) -> str:
    return str(source.canonical_language(LANGUAGE_BY_EXTENSION.get(Path(path).suffix.lower(), "unknown")))


def _text(clone: Path, revision: str, path: str, where: str) -> str:
    try:
        return e0_change._show(clone, revision, path)
    except e0_change.CheckoutFailed as error:
        raise NotPlaced(f"{path} cannot be read at the {where}: {error}") from error


def fix_span(clone: Path, change: Mapping[str, Any]) -> list[int]:
    """The labelled function's lines at the fixing revision: the function of its name in the place it holds among its
    namesakes at the head, when both revisions hold as many of them."""
    path, name = str(change["path"]), str(change["function"])
    start, end = change["function_lines"]
    language = _language(path)
    at_head = e0_change._named(path, _text(clone, str(change["head"]), path, "vulnerable head"), language, name)
    at_fix = e0_change._named(path, _text(clone, str(change["base"]), path, "fixing revision"), language, name)
    held = [index for index, span in enumerate(at_head) if span.start <= end and start <= span.end]
    if not held or len(at_fix) != len(at_head):
        raise NotPlaced(f"the labelled function {name} is not placed at the fixing revision")
    span = at_fix[held[0]]
    return [span.start, span.end]


def fix_change(clone: Path, change: Mapping[str, Any]) -> dict[str, Any]:
    """The change as the push to its fixing revision: from the vulnerable head (`head`, the fix's parent) to the fix
    (`base`), asking about the labelled file and function at the fix. NotPlaced when that cannot be built."""
    if not change.get("base") or not change.get("head"):
        raise NotPlaced("no fixing revision")
    lines = fix_span(clone, change)
    kept = {key: change[key] for key in _KEYS if change.get(key) is not None}
    path = str(change["path"])
    return {
        **kept,
        "base": str(change["head"]),
        "head": str(change["base"]),
        "files": [{"path": path, "head_lines": [lines]}],
        "path": path,
        "function": str(change["function"]),
        "function_lines": lines,
    }


def decision(rows: Sequence[Mapping[str, Any]]) -> tuple[str, list[str]]:
    """The reading of the fixing revision's rows (as E0 judges them): "yes" with the sink lines, "no", or "not
    measured: <why>"."""
    labelled = [row for row in rows if row.get("label") == 1]
    if not labelled:
        return "not measured: no row of the fixing revision is the labelled function", []
    sinks = e0_operations.covering(labelled, FLOW_FAMILY)["joern"]
    if sinks:
        return "yes", sinks
    states = [annotation_state(row, "joern") for row in labelled]
    failed = next((state for state in states if state.state not in (PRESENT, EMPTY)), None)
    if failed is None:
        return "no", []
    words = ": ".join(word for word in (failed.state, failed.statement, reason_code(failed.reason)) if word)
    return f"not measured: joern {words}", []


def _measured(found: dict[str, Any], change: Mapping[str, Any], clone: Path, producers: tuple[Producer, ...], image: str) -> list[Any]:
    """Fill `found` with the rows at the fixing revision and their reading; the rows as computed are returned."""
    fixed = fix_change(clone, change)
    found["function_lines"] = fixed["function_lines"]
    started = time.perf_counter()
    with e0_change.checkout(clone, str(fixed["head"])) as root:
        found["_checkout"] = time.perf_counter() - started
        rows = list(compute_rows(root, fixed, producers))
        FeatureTable(rows)  # the schema holds before anything is read from it
        found["_compute"] = time.perf_counter() - started - found["_checkout"]
        judged = e0_change.carrying_image(rows, image)
        found["rows"] = [e0_change.row_record(root, row) for row in judged]
    found["fix_still_flows"], found["sinks"] = decision(judged)
    found["annotation_digest"] = e0_change.annotation_digest(rows)
    return rows


def check(change: Mapping[str, Any], clone: Path, producers: tuple[Producer, ...], image: str) -> tuple[dict[str, Any], list[Any]]:
    """The fixing-revision check of one covered path example, and its rows as computed. Never raises: a check that
    cannot be made reads "not measured: <why>"."""
    started = time.perf_counter()
    found: dict[str, Any] = {"how": FIX_RULE, "revision": change.get("base"), "parent": change.get("head"), "rows": []}
    found.update(fix_still_flows="not measured: the check did not finish", sinks=[], annotation_digest=None, function_lines=None)
    rows: list[Any] = []
    try:
        rows = _measured(found, change, clone, producers, image)
    except NotPlaced as why:
        found["fix_still_flows"] = f"not measured: {why}"
    except Exception as error:  # noqa: BLE001  (a side reading never ends a run of hours; it says why instead)
        found["fix_still_flows"] = f"not measured: {type(error).__name__}: {error}"[:300]
    found["sessions"] = e0_change.sessions(found["rows"])
    found["times"] = e0_change._times(found, found.pop("_checkout", 0.0), found.pop("_compute", 0.0))
    found["times"]["wall_seconds"] = round(time.perf_counter() - started, 3)
    return found, rows


def progress(entry: Mapping[str, Any]) -> str:
    fix = entry["fix_check"]
    return f"{entry['case_id']} {FIX_UNIT}: fix still flows {fix['fix_still_flows']}, {fix['times']['wall_seconds']:.1f} s"

"""The rows and digests two E0 runs are compared by (`e0_compare`; design.md, Amendments 18 and 19).

A unit is what carries one annotation digest: a change at its head (named by its case), and the fixing-revision check
of a covered path example (named "<case> (fixing revision)", `e0_fix`). A row is keyed by its unit, path and line.

* An answered row of run 1 (a Joern row whose producer succeeded) must be served from the store in run 2 with equal
  bytes; one that is absent, rebuilt or served with other bytes fails the comparison.
* A row that failed in run 1 was never stored (Amendment 18), and a failure of the engine depends on the machine
  (memory, time): rebuilt in run 2 with another outcome, it is listed with both outcomes and does not fail it.
* Every row in both runs must have equal trace bytes: trace rows are recomputed each run, never stored.
* A unit's digest is equal, or differs only through rebuilt rows (the same rows, and every row whose bytes differ is a
  rebuilt one), or differs for another reason, which fails the comparison. A fixing-revision check present in one run
  only is excused when its change differs only through rebuilt rows (its coverage may have changed with them), and so
  is one that could not be made in run 1 (no rows, no digest): it had no answered row to give again.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from benchmarks.driver.e0_report import FIX_UNIT, reason_code

Record = Mapping[str, Any]
Row = Mapping[str, Any]
RowKey = tuple[str, str, int]
DIGEST = "annotation_digest"
REBUILT_ONLY = "differs only through rebuilt rows"


def units(record: Record) -> dict[str, dict[str, Any]]:
    """Each unit of a run by its name: its digest, its rows, and the case it belongs to."""
    found: dict[str, dict[str, Any]] = {}
    for entry in record["changes"]:
        case = str(entry["case_id"])
        found[case] = {"digest": entry.get(DIGEST), "rows": entry["rows"], "case": case, "fix": False}
        fix = entry.get("fix_check")
        if fix is not None:
            found[f"{case} {FIX_UNIT}"] = {"digest": fix.get(DIGEST), "rows": fix.get("rows") or [], "case": case, "fix": True}
    return found


def rows(record: Record, *, fix: bool | None = None) -> dict[RowKey, Row]:
    """Every row of a run by its key; with `fix`, only the rows of the heads (False) or of the fixing revisions (True)."""
    return {
        (name, str(row["path"]), int(row["line"])): row
        for name, unit in units(record).items()
        if fix is None or unit["fix"] is fix
        for row in unit["rows"]
    }


def where(key: RowKey) -> str:
    return f"  {key[0]} {key[1]}:{key[2]}"


def undigested(record: Record) -> bool:
    return any(DIGEST not in row[producer] for row in rows(record).values() for producer in ("trace", "joern"))


def _answered_problem(key: RowKey, row: Row, later: Row | None) -> str | None:
    """Why an answered row of run 1 does not hold in run 2, or None when it was served with equal bytes."""
    said = f"{where(key)}: answered in run 1"
    if later is None:
        return f"{said}, absent from run 2"
    if later["joern"].get("cache") != "hit":
        keyed = "" if later["joern"].get("cache_key") == row["joern"].get("cache_key") else "; its key differs from run 1's"
        return f"{said}, not served from the store in run 2 (cache {later['joern'].get('cache')}{keyed})"
    if later["joern"].get(DIGEST) != row["joern"].get(DIGEST):
        return f"{said}, served from the store in run 2 with other bytes"
    return None


def answered_rows(first: Record, second: Record) -> tuple[int, list[str]]:
    """How many rows of run 1 were answered, and a line for each one run 2 does not give again from the store."""
    later = rows(second)
    answered = {key: row for key, row in rows(first).items() if row["joern"].get("ok") is True}
    found = (_answered_problem(key, row, later.get(key)) for key, row in answered.items())
    return len(answered), [line for line in found if line is not None]


def _differs(first: Record, second: Record, producer: str) -> dict[RowKey, tuple[Row, Row]]:
    """The rows in both runs whose `producer` annotation has other bytes in run 2, with both rows."""
    later = rows(second)
    return {
        key: (row, later[key])
        for key, row in rows(first).items()
        if key in later and later[key][producer].get(DIGEST) != row[producer].get(DIGEST)
    }


def _cause(row: Row) -> str:
    return reason_code(row["joern"].get("reason")) or str(row["joern"].get("statement") or "no reason recorded")


def outcome(row: Row) -> str:
    """A Joern row's outcome in words: answered, or failed with its reason code (or its statement)."""
    return "answered" if row["joern"].get("ok") is True else f"failed ({_cause(row)})"


def rebuilt_rows(first: Record, second: Record) -> dict[RowKey, str]:
    """Each row that failed in run 1 and whose Joern annotation has other bytes in run 2, with a line naming both
    outcomes: its session was rebuilt (nothing failed is stored) and the failure depends on the machine."""
    return {
        key: f"{where(key)}: failed in run 1 ({_cause(row)}), rebuilt in run 2: {outcome(later)}"
        for key, (row, later) in _differs(first, second, "joern").items()
        if row["joern"].get("ok") is not True
    }


def trace_rows(first: Record, second: Record) -> dict[RowKey, str]:
    """A line for each row in both runs whose trace annotation has other bytes in run 2 (trace rows are recomputed)."""
    return {key: f"{where(key)}: trace annotation differs in run 2" for key in _differs(first, second, "trace")}


def _keys(unit: Mapping[str, Any]) -> set[tuple[str, int]]:
    return {(str(row["path"]), int(row["line"])) for row in unit["rows"]}


def _only_rebuilt(name: str, one: Mapping[str, Any], two: Mapping[str, Any], first: Record, second: Record) -> bool:
    """Is every row of the unit whose bytes differ a rebuilt one, over the same rows, with at least one?"""
    if _keys(one) != _keys(two):
        return False
    joern, trace = _differs(first, second, "joern"), _differs(first, second, "trace")
    rebuilt = rebuilt_rows(first, second)
    mine = [key for key in joern if key[0] == name]
    return bool(mine) and all(key in rebuilt for key in mine) and not any(key[0] == name for key in trace)


def unit_status(name: str, first: Record, second: Record) -> tuple[str, bool]:
    """A unit's digest in words, and whether the comparison holds for it (module docstring)."""
    one, two = units(first).get(name), units(second).get(name)
    if one is None or two is None:
        return f"absent from run {1 if one is None else 2}", False
    if one["digest"] == two["digest"]:
        return "equal", True
    if one["fix"] and one["digest"] is None and not one["rows"]:
        return "differs: the check could not be made in run 1", True
    if _only_rebuilt(name, one, two, first, second):
        return REBUILT_ONLY, True
    return "differs", False


def statuses(first: Record, second: Record) -> dict[str, tuple[str, bool]]:
    """Every unit of either run, in run 1's order, with its status; a fixing-revision check present in one run only is
    excused when its change differs only through rebuilt rows."""
    names = list(dict.fromkeys([*units(first), *units(second)]))
    found = {name: unit_status(name, first, second) for name in names}
    every = {**units(second), **units(first)}
    for name, (status, holds) in found.items():
        unit = every[name]
        if not holds and unit["fix"] and status.startswith("absent") and found[unit["case"]][0] == REBUILT_ONLY:
            found[name] = (f"{status}: its change's coverage moved with rebuilt rows", True)
    return found


def run_status(first: Record, second: Record, found: Mapping[str, tuple[str, bool]], rebuilt: int) -> tuple[str, bool]:
    """The run's annotation digest (over the changes at their heads) in words, and whether it holds."""
    one, two = first["summary"].get(DIGEST), second["summary"].get(DIGEST)
    if one and one == two:
        return "equal", True
    every = {**units(second), **units(first)}
    heads = {name: status for name, status in found.items() if not every[name]["fix"]}
    beyond = sorted(name for name, (_, holds) in heads.items() if not holds)
    if beyond:
        verb = "differs" if len(beyond) == 1 else "differ"
        return f"differs, not only through rebuilt rows: {', '.join(beyond)} {verb} beyond them", False
    if not one or not any(status == REBUILT_ONLY for status, _ in heads.values()):
        return "differs, not only through rebuilt rows: every change's digest is equal, the run's is not", False
    return f"differs only through {count(rebuilt, 'rebuilt row')}", True


def count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")

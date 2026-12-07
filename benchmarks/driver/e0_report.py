"""E0's report: what the record's entries say per family, language and producer (tasks.md 4.1); `e0_markdown` writes it.

Read from the entries `e0_change.measure_change` returns, and nothing else.

* Coverage is decided per row by `annotation_state.covers` and recorded in each entry (`e0_change`); this module
  reads only that. For access control a present annotation covers the labelled function; for path only a
  source-to-sink flow does (design.md, Amendment 16). Empty, failed and masked never cover, and the causes keep empty
  apart from failed (Amendment 15).
* Readiness is one verdict per family: ready when at least four of its five examples are covered by any annotation,
  trace or Joern (requirement 5.4, Amendment 16), with the examples and causes that hold it listed (5.5). The counts
  per producer whose arm reports the family (design.md "E1") stay beside the verdict, as counts: arms B and C each show
  one producer. For path, a Joern annotation that is present with no flow (a dominance answer only) is counted in its
  own column and covers nothing. A family with an example the run could not measure (its checkout refused, a
  producer's walk raised) is neither ready nor not: it reads "not measured", with how many changes were not.
* A run with any change not measured, vulnerable or ordinary, still writes its record and report, and the command
  exits NOT_MEASURED_EXIT (3), apart from 0 (every change measured) and 2 (refused before the first checkout): a
  number from such a run is not a measurement.
* The causes group by the state, the closed-list statement and the recorded reason up to its first colon (design.md,
  Amendment 11: one statement covers several reasons); the whole reason stays in each row of the record.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from openultrasast.hunt.annotation_state import PRESENT, PRODUCERS, STATES
from openultrasast.hunt.book import FAMILIES, LANGUAGES

FAMILY_PRODUCERS = {"access_control": ("trace", "joern"), "path": ("joern",)}
FLOW_FAMILY = "path"
NO_FLOW = "no source-to-sink flow reaches the function"
READY_AT = 4
NOT_MEASURED_EXIT = 3

Entry = Mapping[str, Any]


def reason_code(reason: object) -> str | None:
    """A recorded reason up to its first colon: the code, without the words (and the paths) after it."""
    return None if reason is None else str(reason).split(":", 1)[0].strip()


def vulnerable(entries: Sequence[Entry]) -> list[Entry]:
    return [entry for entry in entries if entry.get("kind") == "vulnerability"]


def _covered(entry: Entry, producer: str) -> bool:
    return entry["labelled"][producer].get("covered") is True


def covered_by(entry: Entry) -> list[str]:
    """The producers whose annotation covers the example's labelled function for its family, as recorded."""
    return [producer for producer in PRODUCERS if _covered(entry, producer)]


def _dominance_only(entry: Entry) -> bool:
    """A Joern annotation present that covers nothing: for a path example, a dominance answer and no flow."""
    return entry["labelled"]["joern"]["state"] == PRESENT and not _covered(entry, "joern")


def by_family_language(entries: Sequence[Entry]) -> dict[str, dict[str, dict[str, Any]]]:
    """Per family and language, the vulnerable examples, how many any annotation covers, and the state of each
    producer's annotation of the label."""
    table: dict[str, dict[str, dict[str, Any]]] = {
        family: {language: {"examples": 0, "covered": 0, **{p: dict.fromkeys(STATES, 0) for p in PRODUCERS}} for language in LANGUAGES}
        for family in FAMILIES
    }
    for entry in vulnerable(entries):
        cell = table[entry["family"]][entry["language"]]
        cell["examples"] += 1
        cell["covered"] += 1 if covered_by(entry) else 0
        for producer in PRODUCERS:
            cell[producer][entry["labelled"][producer]["state"]] += 1
    return table


def _held(entry: Entry, producers: Sequence[str]) -> dict[str, Any]:
    return {"case_id": entry["case_id"], "language": entry["language"], **{p: dict(entry["labelled"][p]) for p in producers}}


def readiness(entries: Sequence[Entry]) -> dict[str, dict[str, Any]]:
    """Per family: how many examples any annotation covers, the verdict, the counts per producer beside it (counts, not
    verdicts), for path the dominance-only count, and the examples that hold the family with each producer's state."""
    result: dict[str, dict[str, Any]] = {}
    for family, producers in FAMILY_PRODUCERS.items():
        examples = [entry for entry in vulnerable(entries) if entry["family"] == family]
        covered = sum(1 for entry in examples if covered_by(entry))
        not_measured = sum(1 for entry in examples if "failure" in entry)
        found: dict[str, Any] = {
            "covered": covered,
            "examples": len(examples),
            "not_measured": not_measured,
            "ready": None if not_measured else covered >= READY_AT,
            "by_producer": {producer: sum(1 for entry in examples if _covered(entry, producer)) for producer in producers},
            "not_covered": [_held(entry, producers) for entry in examples if not covered_by(entry)],
        }
        if family == FLOW_FAMILY:
            found["dominance_only"] = sum(1 for entry in examples if _dominance_only(entry))
        result[family] = found
    return result


def verdict(found: Mapping[str, Any]) -> str:
    """A readiness entry in words: ready, not ready, or not measured with how many of its changes were not."""
    if found["not_measured"]:
        return f"not measured ({found['not_measured']} of {found['examples']} changes not measured)"
    return "ready" if found["ready"] else "not ready"


def readiness_line(family: str, found: Mapping[str, Any]) -> str:
    """One family's readiness on one line, the verdict last."""
    counts = [f"{producer} {count}" for producer, count in found["by_producer"].items()]
    if "dominance_only" in found:
        counts.append(f"dominance only {found['dominance_only']}")
    return f"{family}: {found['covered']} of {found['examples']} covered by any annotation ({', '.join(counts)}); {verdict(found)}"


def exit_status(entries: Sequence[Entry]) -> int:
    """The command's exit status after a run: NOT_MEASURED_EXIT when any change was not measured, otherwise 0."""
    return NOT_MEASURED_EXIT if any("failure" in entry for entry in entries) else 0


def cause_statement(labelled: Mapping[str, Any]) -> str | None:
    """The statement of an annotation that does not cover: its own, or for a present one, that no flow reaches."""
    return NO_FLOW if labelled["state"] == PRESENT and labelled.get("covered") is False else labelled.get("statement")


def causes(entries: Sequence[Entry]) -> dict[str, list[dict[str, Any]]]:
    """Per producer, the vulnerable examples not covered, grouped by state, statement and reason code."""
    result: dict[str, list[dict[str, Any]]] = {}
    for producer in PRODUCERS:
        groups: dict[tuple[str, str | None, str | None], list[str]] = {}
        for entry in vulnerable(entries):
            labelled = entry["labelled"][producer]
            if not _covered(entry, producer):
                key = (labelled["state"], cause_statement(labelled), reason_code(labelled["reason"]))
                groups.setdefault(key, []).append(str(entry["case_id"]))
        ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0][0], item[0][1] or "", item[0][2] or ""))
        result[producer] = [
            {"state": state, "statement": statement, "reason": reason, "count": len(cases), "cases": sorted(cases)}
            for (state, statement, reason), cases in ordered
        ]
    return result


def ordinary(entries: Sequence[Entry]) -> dict[str, Any]:
    """The ordinary examples, how many carry a present annotation per producer, and their rows by state (5.3)."""
    examples = [entry for entry in entries if entry.get("kind") == "ordinary"]
    result: dict[str, Any] = {"examples": len(examples)}
    for producer in PRODUCERS:
        rows = Counter(row[producer]["state"] for entry in examples for row in entry["rows"])
        with_present = sum(1 for entry in examples if any(row[producer]["state"] == PRESENT for row in entry["rows"]))
        result[producer] = {"with_present": with_present, "rows": {state: rows.get(state, 0) for state in STATES}}
    return result


def run_digest(entries: Sequence[Entry]) -> str:
    """The digest of the run's annotation bytes: every change's digest, in the book's order."""
    payload = [[entry["case_id"], entry["annotation_digest"]] for entry in entries]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()


def summarise(entries: Sequence[Entry]) -> dict[str, Any]:
    cache = Counter(str(row["joern"].get("cache")) for entry in entries for row in entry["rows"])
    return {
        "readiness": readiness(entries),
        "by_family_language": by_family_language(entries),
        "causes": causes(entries),
        "ordinary": ordinary(entries),
        "cache": dict(sorted(cache.items())),
        "rows_not_stored": cache.get("not_stored", 0),
        "unmeasured_changes": sorted(str(entry["case_id"]) for entry in entries if "failure" in entry),
        # A JVM takes seconds to start: a session that started in less is read as a failed launch until its rows say not.
        "sessions_under_a_second": sorted(
            f"{entry['case_id']} ({session['build_language']})"
            for entry in entries
            for session in entry["sessions"]
            if session["started"] and session["startup_seconds"] < 1.0
        ),
        "annotation_digest": run_digest(entries),
    }

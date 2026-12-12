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
  Amendment 11: one statement covers several reasons); the whole reason stays in each row of the record. No list of
  reasons is kept here: a reason code a producer adds (such as "engine out of memory") is grouped as it comes.
* The engine sessions the run started are listed with the recorded cause of the rows that started them ("answered",
  or the rows' reason codes), so a second run reads "rebuilt N sessions" by cause, not a bare process count
  (Amendment 18). The sessions of a fixing-revision check (`e0_fix`) are listed with them, named
  "<case> (fixing revision)".
* Beside path coverage (Amendment 19): for the covered path examples, how many fixing revisions still receive a flow
  (`e0_fix`; a check that could not be made is counted "not measured" and changes no coverage), and how many ordinary
  changes received a flow (at least one Joern row with a flow), by case.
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
FIX_UNIT = "(fixing revision)"
HEAD_REVISION = "head"
FIXING_REVISION = "fixing_revision"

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
            found["fix_still_flows"] = fix_still_flows(examples)
        result[family] = found
    return result


def fix_still_flows(examples: Sequence[Entry]) -> dict[str, Any]:
    """Of the covered path examples, how many fixing revisions still receive a flow, how many do not, and how many
    were not measured (a check that did not run reads not measured), with each example's reading (Amendment 19)."""
    said = {
        str(entry["case_id"]): str((entry.get("fix_check") or {}).get("fix_still_flows") or "not measured: not checked")
        for entry in examples
        if covered_by(entry)
    }
    readings = Counter(reading if reading in ("yes", "no") else "not_measured" for reading in said.values())
    return {"covered": len(said), "yes": readings["yes"], "no": readings["no"], "not_measured": readings["not_measured"], "cases": said}


def fix_cell(found: Mapping[str, Any]) -> str:
    """The covered path examples whose fix still flows, in words: "k of n", with how many were not measured."""
    fix = found["fix_still_flows"]
    return f"{fix['yes']} of {fix['covered']}" + (f" ({fix['not_measured']} not measured)" if fix["not_measured"] else "")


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
    if "fix_still_flows" in found:
        counts.append(f"fix still flows {fix_cell(found)}")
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
    flowing = [str(entry["case_id"]) for entry in examples if any(_has_flow(row) for row in entry["rows"])]
    result.update(with_flow=len(flowing), with_flow_cases=sorted(flowing))
    return result


def _has_flow(row: Mapping[str, Any]) -> bool:
    return row["joern"]["state"] == PRESENT and int(row["joern"].get("flows") or 0) > 0


def ordinary_flow_text(found: Mapping[str, Any]) -> str:
    """The ordinary changes that received a flow, in words: "k of n (cases)"."""
    cases = f" ({', '.join(found['with_flow_cases'])})" if found["with_flow_cases"] else ""
    return f"{found['with_flow']} of {found['examples']}{cases}"


def run_digest(entries: Sequence[Entry]) -> str:
    """The digest of the run's annotation bytes: every change's digest, in the book's order."""
    payload = [[entry["case_id"], entry["annotation_digest"]] for entry in entries]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()


def session_cause(session: Mapping[str, Any]) -> str:
    """A started session's cause: the recorded causes of the rows that started it, in one string."""
    return ", ".join(sorted(session.get("causes") or {})) or "unrecorded"


def _session_units_with_revision(entry: Entry) -> list[tuple[str, Mapping[str, Any], str]]:
    """A change's head and fixing-revision sessions, with a machine-readable revision side."""
    units = [(str(entry["case_id"]), session, HEAD_REVISION) for session in entry["sessions"]]
    fix = entry.get("fix_check") or {}
    return units + [(f"{entry['case_id']} {FIX_UNIT}", session, FIXING_REVISION) for session in fix.get("sessions", [])]


def session_units(entry: Entry) -> list[tuple[str, Mapping[str, Any]]]:
    """A change's engine sessions, each with the name it is listed by: the case at its head, and "<case> (fixing
    revision)" for the sessions of its fixing-revision check (Amendment 19)."""
    return [(name, session) for name, session, _revision in _session_units_with_revision(entry)]


def engine_sessions(entries: Sequence[Entry]) -> dict[str, Any]:
    """The started sessions, split between head and fixing revision, with the cause of their rows."""
    started = [
        {
            "case_id": name,
            "build_language": session["build_language"],
            "cause": session_cause(session),
            "revision": revision,
        }
        for entry in entries
        for name, session, revision in _session_units_with_revision(entry)
        if session["started"]
    ]
    by_cause = Counter(session["cause"] for session in started)
    by_revision = Counter(session["revision"] for session in started)
    return {
        "started": len(started),
        "by_revision": {HEAD_REVISION: by_revision[HEAD_REVISION], FIXING_REVISION: by_revision[FIXING_REVISION]},
        "by_cause": dict(sorted(by_cause.items())),
        "sessions": started,
    }


def _revision_counts(found: Mapping[str, Any]) -> tuple[int, int]:
    """Read a coherent split, or normalize explicit fixing-revision evidence to the started total."""
    total = int(found["started"])
    recorded = found.get("by_revision")
    recorded_fixing = 0
    if isinstance(recorded, Mapping):
        head, fixing = recorded.get(HEAD_REVISION), recorded.get(FIXING_REVISION)
        if type(head) is int and type(fixing) is int and head >= 0 and fixing >= 0 and head + fixing == total:
            return head, fixing
        if type(fixing) is int and fixing >= 0:
            recorded_fixing = fixing

    sessions = found.get("sessions")
    if not isinstance(sessions, Sequence) or isinstance(sessions, (str, bytes)):
        sessions = ()
    session_fixing = 0
    for session in sessions:
        if isinstance(session, Mapping):
            revision = session.get("revision")
            if revision not in (HEAD_REVISION, FIXING_REVISION):
                case_id = session.get("case_id")
                revision = FIXING_REVISION if isinstance(case_id, str) and case_id.endswith(f" {FIX_UNIT}") else HEAD_REVISION
            session_fixing += revision == FIXING_REVISION
    fixing = min(total, max(recorded_fixing, session_fixing))
    return total - fixing, fixing


def by_cause_text(found: Mapping[str, Any]) -> str:
    """The total, head/fixing-revision split and, when present, recorded causes of started sessions."""
    head, fixing = _revision_counts(found)
    counts = f"{found['started']} total (head {head}, fixing revision {fixing})"
    causes = ", ".join(f"{cause} {count}" for cause, count in found["by_cause"].items())
    return f"{counts}, by the recorded cause of their rows: {causes}" if causes else counts


def summarise(entries: Sequence[Entry]) -> dict[str, Any]:
    cache = Counter(str(row["joern"].get("cache")) for entry in entries for row in entry["rows"])
    fix_rows = [row for entry in entries for row in (entry.get("fix_check") or {}).get("rows", [])]
    return {
        "readiness": readiness(entries),
        "by_family_language": by_family_language(entries),
        "causes": causes(entries),
        "ordinary": ordinary(entries),
        "cache": dict(sorted(cache.items())),
        "rows_not_stored": cache.get("not_stored", 0),
        "fix_check_cache": dict(sorted(Counter(str(row["joern"].get("cache")) for row in fix_rows).items())),
        "unmeasured_changes": sorted(str(entry["case_id"]) for entry in entries if "failure" in entry),
        # A JVM takes seconds to start: a session that started in less is read as a failed launch until its rows say not.
        "sessions_under_a_second": sorted(
            f"{name} ({session['build_language']})"
            for entry in entries
            for name, session in session_units(entry)
            if session["started"] and session["startup_seconds"] < 1.0
        ),
        "engine_sessions": engine_sessions(entries),
        "annotation_digest": run_digest(entries),
    }

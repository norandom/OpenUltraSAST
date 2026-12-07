"""E0's report: what the record's entries say per family, language and producer, and its Markdown (tasks.md 4.1).

Read from the entries `e0_change.measure_change` returns, and nothing else.

* Coverage is the state of the labelled function's annotation (`hunt/annotation_state.py`): present covers it; empty,
  failed and masked do not, and the causes keep empty apart from failed (design.md, Amendment 15).
* Readiness is per family and per producer whose arm reports the family (design.md "E1": the prover's trace for
  access control; Joern's results for path traversal, and for access control through the dominance answer). A family
  with fewer than four of its five examples covered by a producer is not ready for that producer's arm (requirement
  5.4), and its examples and causes are listed (5.5).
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
READY_AT = 4

Entry = Mapping[str, Any]


def reason_code(reason: object) -> str | None:
    """A recorded reason up to its first colon: the code, without the words (and the paths) after it."""
    return None if reason is None else str(reason).split(":", 1)[0].strip()


def _vulnerable(entries: Sequence[Entry]) -> list[Entry]:
    return [entry for entry in entries if entry.get("kind") == "vulnerability"]


def by_family_language(entries: Sequence[Entry]) -> dict[str, dict[str, dict[str, Any]]]:
    """Per family and language, the vulnerable examples and the state of each producer's annotation of the label."""
    table: dict[str, dict[str, dict[str, Any]]] = {
        family: {language: {"examples": 0, **{p: dict.fromkeys(STATES, 0) for p in PRODUCERS}} for language in LANGUAGES}
        for family in FAMILIES
    }
    for entry in _vulnerable(entries):
        cell = table[entry["family"]][entry["language"]]
        cell["examples"] += 1
        for producer in PRODUCERS:
            cell[producer][entry["labelled"][producer]["state"]] += 1
    return table


def _held(entry: Entry, producer: str) -> dict[str, Any]:
    labelled = entry["labelled"][producer]
    return {"case_id": entry["case_id"], "language": entry["language"], **labelled}


def readiness(entries: Sequence[Entry]) -> dict[str, dict[str, dict[str, Any]]]:
    """Per family and producer: how many examples its annotation covers, whether the family is ready, and what holds it."""
    result: dict[str, dict[str, dict[str, Any]]] = {}
    for family, producers in FAMILY_PRODUCERS.items():
        examples = [entry for entry in _vulnerable(entries) if entry["family"] == family]
        result[family] = {}
        for producer in producers:
            covered = sum(1 for entry in examples if entry["labelled"][producer]["state"] == PRESENT)
            result[family][producer] = {
                "covered": covered,
                "examples": len(examples),
                "ready": covered >= READY_AT,
                "not_covered": [_held(entry, producer) for entry in examples if entry["labelled"][producer]["state"] != PRESENT],
            }
    return result


def causes(entries: Sequence[Entry]) -> dict[str, list[dict[str, Any]]]:
    """Per producer, the vulnerable examples not covered, grouped by state, statement and reason code."""
    result: dict[str, list[dict[str, Any]]] = {}
    for producer in PRODUCERS:
        groups: dict[tuple[str, str | None, str | None], list[str]] = {}
        for entry in _vulnerable(entries):
            labelled = entry["labelled"][producer]
            if labelled["state"] != PRESENT:
                key = (labelled["state"], labelled["statement"], reason_code(labelled["reason"]))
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


# ---- Markdown ----


def _cell(value: object) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.1f}"
    return str(value).replace("|", "/").replace("\n", " ")


def _table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(_cell(value) for value in row) + " |" for row in rows]
    return [*lines, ""]


def _state(labelled: Mapping[str, Any]) -> str:
    words = [labelled["state"], labelled.get("statement"), reason_code(labelled.get("reason"))]
    return ": ".join(str(word) for word in words if word)


def _header(record: Mapping[str, Any]) -> list[str]:
    book, image, processes = record["book"], record["image"], record["engine_processes"]
    keys, quick = record["api_keys"], record["summary"]["sessions_under_a_second"]
    by_program = ", ".join(f"{program} {count}" for program, count in processes["by_program"].items()) or "none"
    return [
        "# E0, the delivery check of the dspy driver",
        "",
        f"- book: {book['digest']} (frozen {book['frozen_at']})",
        f"- changes: {book['changes']}, {book['vulnerable']} vulnerable, {book['ordinary']} ordinary",
        f"- image stamp: {image['stamp_digest']} ({image['files']} entries, {image['bytes']} bytes under {', '.join(image['roots'])})",
        f"- reserved-repository guard: {record['guard']['reserved_identities_read']} identities read",
        f"- API keys: {'none set' if not keys['set'] else ', '.join(keys['set'])} (checked: {', '.join(keys['checked'])})",
        f"- engine processes started: {processes['total']} ({by_program}); every process started: {processes['all']}",
        f"- wall: {record['wall_seconds']:.1f} s; annotation digest: {record['summary']['annotation_digest']}",
        f"- changes not measured: {', '.join(record['summary']['unmeasured_changes']) or 'none'}",
        f"- engine sessions started in under one second: {len(quick)} (a JVM takes seconds to start; read these before their rows)"
        + (f": {', '.join(quick)}" if quick else ""),
        "",
    ]


def _readiness(summary: Mapping[str, Any]) -> list[str]:
    lines = ["## Readiness", "", "Four of five covered, or not ready (requirement 5.4).", ""]
    rows = []
    held = []
    for family, producers in summary["readiness"].items():
        for producer, found in producers.items():
            rows.append((family, producer, found["covered"], found["examples"], "ready" if found["ready"] else "not ready"))
            if not found["ready"]:
                items = "; ".join(f"{item['case_id']} ({item['language']}: {_state(item)})" for item in found["not_covered"])
                held.append(f"- {family}, {producer}: not ready, held by {items}")
    return [*lines, *_table(("family", "producer", "covered", "examples", "readiness"), rows), *held, ""]


def _families(summary: Mapping[str, Any]) -> list[str]:
    rows = []
    for family, languages in summary["by_family_language"].items():
        for language, cell in languages.items():
            counts = [cell[producer][state] for producer in PRODUCERS for state in (PRESENT, "empty", "failed")]
            rows.append((family, language, cell["examples"], *counts))
    header = (
        "family",
        "language",
        "examples",
        *(f"{producer} {state}" for producer in PRODUCERS for state in (PRESENT, "empty", "failed")),
    )
    return ["## Vulnerable examples by family and language", "", *_table(header, rows)]


def _examples(entries: Sequence[Entry]) -> list[str]:
    rows = []
    for entry in _vulnerable(entries):
        labelled = [row for row in entry["rows"] if row["label"] == 1]
        flows = sum(row["joern"]["flows"] for row in labelled)
        dominance = sum(row["joern"]["dominance"] for row in labelled)
        decorator = entry.get("decorators", {}).get("guard_is_decorator")
        rows.append(
            (
                entry["case_id"],
                entry["family"],
                entry["language"],
                len(labelled),
                _state(entry["labelled"]["trace"]),
                _state(entry["labelled"]["joern"]),
                flows,
                dominance,
                decorator,
            )
        )
    header = ("case", "family", "language", "labelled rows", "trace", "joern", "flows", "dominance answers", "guard is a decorator")
    rule = next((entry["decorators"]["how"] for entry in entries if "decorators" in entry), "")
    return ["## Vulnerable examples", "", *_table(header, rows), f"Guard is a decorator: {rule}.", ""]


def _causes(summary: Mapping[str, Any]) -> list[str]:
    lines = ["## Causes", "", "The vulnerable examples a producer does not cover, by state, statement and recorded reason.", ""]
    for producer, groups in summary["causes"].items():
        rows = [(group["state"], group["statement"], group["reason"], group["count"], ", ".join(group["cases"])) for group in groups]
        lines += [f"### {producer}", "", *_table(("state", "statement", "reason", "count", "examples"), rows)]
    return lines


def _ordinary(summary: Mapping[str, Any]) -> list[str]:
    found = summary["ordinary"]
    rows = [(producer, found[producer]["with_present"], *(found[producer]["rows"][state] for state in STATES)) for producer in PRODUCERS]
    lines = ["## Ordinary examples", "", f"{found['examples']} ordinary examples (requirement 5.3).", ""]
    return [*lines, *_table(("producer", "examples with a present annotation", *(f"rows {state}" for state in STATES)), rows)]


def _times(entries: Sequence[Entry]) -> list[str]:
    names = ("checkout_seconds", "compute_seconds", "trace_seconds", "joern_startup_seconds", "joern_query_seconds")
    rows = [(entry["case_id"], *(entry["times"][name] for name in names)) for entry in entries]
    sessions = [
        (
            entry["case_id"],
            s["build_language"],
            s["rows"],
            s["answered_from_store"],
            "yes" if s["started"] else "no",
            s["startup_seconds"],
            s["query_seconds"],
            s["exit_statuses"] or "-",
            s["source_bytes"],
        )
        for entry in entries
        for s in entry["sessions"]
    ]
    header = ("case", "build language", "rows", "from the store", "started", "start-up s", "query s", "exit", "source bytes")
    lines = ["## Producer times", "", "Start-up once per engine session, apart from the query time (requirement 5.6).", ""]
    return [
        *lines,
        *_table(("case", "checkout s", "rows s", "trace s", "joern start-up s", "joern query s"), rows),
        *_table(header, sessions),
    ]


def _cache(summary: Mapping[str, Any]) -> list[str]:
    rows = list(summary["cache"].items())
    return ["## Joern cache", "", *_table(("state", "rows"), rows), f"Rows not stored: {summary['rows_not_stored']}.", ""]


def _rows(entries: Sequence[Entry]) -> list[str]:
    rows = []
    for entry in entries:
        for row in entry["rows"]:
            trace, joern = row["trace"], row["joern"]
            where = f"{row['path']}:{row['line']}"
            rows.append(
                (
                    entry["case_id"],
                    where,
                    row["label"],
                    _state(trace),
                    trace["bytes_read"],
                    _state(joern),
                    joern["cache"],
                    joern["bytes_read"],
                    joern["exit_status"],
                    joern["query_seconds"],
                )
            )
    header = ("case", "row", "label", "trace", "trace bytes", "joern", "cache", "joern bytes", "exit", "query s")
    return ["## Rows", "", "Every row with the bytes its producers read and the engine's exit status.", "", *_table(header, rows)]


def markdown(record: Mapping[str, Any]) -> str:
    entries, summary = record["changes"], record["summary"]
    sections = (
        _header(record),
        _readiness(summary),
        _families(summary),
        _examples(entries),
        _causes(summary),
        _ordinary(summary),
        _times(entries),
        _cache(summary),
        _rows(entries),
    )
    return "\n".join(line for section in sections for line in section)

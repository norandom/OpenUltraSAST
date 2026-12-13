"""E0's report in Markdown, from the record `e0.run` writes (tasks.md 4.1); the numbers are `e0_report`'s.

The sections, in order: the run's header (book, image's engine and code digests, guard, keys, engine sessions by cause,
engine processes, exit status), readiness one verdict per family with the counts per producer beside it and, for path,
how many covered examples' fixes still flow and how many ordinary changes received a flow (Amendment 19), the
vulnerable examples by family and language and one by one (which producers cover each, whether the fix still flows),
the operation each covering annotation names, the causes, the ordinary examples, the producer times (the fixing-
revision checks among them), the Joern cache, and every row.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from benchmarks.driver.e0_report import (
    FAMILY_PRODUCERS,
    FIX_UNIT,
    Entry,
    by_cause_text,
    cause_statement,
    covered_by,
    fix_cell,
    ordinary_flow_text,
    reason_code,
    session_units,
    verdict,
    vulnerable,
)
from openultrasast.hunt.annotation_state import PRESENT, PRODUCERS, STATES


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
    words = [labelled["state"], cause_statement(labelled), reason_code(labelled.get("reason"))]
    return ": ".join(str(word) for word in words if word)


def _header(record: Mapping[str, Any]) -> list[str]:
    book, image, processes = record["book"], record["image"], record["engine_processes"]
    keys, quick = record["api_keys"], record["summary"]["sessions_under_a_second"]
    by_program = ", ".join(f"{program} {count}" for program, count in processes["by_program"].items()) or "none"
    return [
        "# E0, the delivery check of the dspy driver",
        "",
        f"- book: {book['digest']} (frozen {book['frozen_at']})",
        _measurement_evidence(record),
        f"- changes: {book['changes']}, {book['vulnerable']} vulnerable, {book['ordinary']} ordinary",
        f"- image stamp, engine digest (in the Joern cache key): {image['stamp_digest']} ({image['files']} entries, "
        f"{image['bytes']} bytes under {', '.join(image['roots'])}, without the package)",
        f"- code digest (the package and the driver, not in the Joern cache key): {image['code_digest']} "
        f"({image['code']['files']} entries, {image['code']['bytes']} bytes under {', '.join(image['code']['paths'])})",
        f"- engine as the run finds it: {', '.join(f'{name} {path}' for name, path in image['engine'].items())}",
        f"- reserved-repository guard: {record['guard']['reserved_identities_read']} identities read from "
        + ", ".join(f"{count} of {pattern}" for pattern, count in record["guard"]["sources"].items()),
        f"- API keys: {'none set' if not keys['set'] else ', '.join(keys['set'])} (checked: {', '.join(keys['checked'])})",
        f"- engine sessions started: {by_cause_text(record['summary']['engine_sessions'])}",
        f"- engine processes started: {processes['total']} ({by_program}); every process started: {processes['all']}",
        f"- wall: {record['wall_seconds']:.1f} s; annotation digest: {record['summary']['annotation_digest']}",
        f"- changes not measured: {', '.join(record['summary']['unmeasured_changes']) or 'none'}",
        _exit_line(record),
        f"- engine sessions started in under one second: {len(quick)} (a JVM takes seconds to start; read these before their rows)"
        + (f": {', '.join(quick)}" if quick else ""),
        "",
    ]


def _measurement_evidence(record: Mapping[str, Any]) -> str:
    contract = record.get("census_contract_version")
    if contract is None:
        return "- measurement evidence: legacy record (proof, graph, and question fields may be not recorded)"
    return f"- measurement evidence: current census contract {contract}"


def _exit_line(record: Mapping[str, Any]) -> str:
    unmeasured = len(record["summary"]["unmeasured_changes"])
    if not unmeasured:
        return "- the command exits 0: every change was measured"
    changes = record["book"]["changes"]
    return f"- the command exits {record['exit_status']}: {unmeasured} of {changes} changes not measured, so this run is not a measurement"


READINESS_RULE = (
    "One verdict per family: ready when at least four of five vulnerable examples are covered by any annotation, trace "
    "or Joern (requirement 5.4, Amendment 16); not measured when a change was not. For path, covered means a "
    "source-to-sink flow reaches the labelled function: a Joern answer with a dominance answer and no flow is counted "
    "under dominance only and does not cover. The columns per producer are counts beside the verdict, not verdicts."
)
PATH_COVERAGE = (
    "A covered path example means a route-handler parameter or request accessor reaches a listed file sink in the "
    'labelled function; it does not say the flow is the defect: see the column "covered, fix still flows" (whether '
    "the fixing revision still receives a flow) and the count of ordinary changes that received a flow (Amendment 19)."
)


def _held_item(item: Mapping[str, Any], producers: Sequence[str]) -> str:
    return f"{item['case_id']} ({item['language']}: " + ", ".join(f"{p} {_state(item[p])}" for p in producers) + ")"


def _readiness(summary: Mapping[str, Any]) -> list[str]:
    rows = []
    held = []
    for family, found in summary["readiness"].items():
        of = found["examples"]
        counts = [f"{found['by_producer'][p]} of {of}" if p in found["by_producer"] else None for p in PRODUCERS]
        fix = fix_cell(found) if "fix_still_flows" in found else None
        rows.append((family, f"{found['covered']} of {of}", verdict(found), *counts, found.get("dominance_only"), fix))
        if found["ready"] is not True:
            items = "; ".join(_held_item(item, FAMILY_PRODUCERS[family]) for item in found["not_covered"])
            suffix = f", held by {items}" if items else ""
            held.append(f"- {family}: {verdict(found)}{suffix}")
    header = (
        "family",
        "covered by any annotation",
        "readiness",
        *(f"{p} covers" for p in PRODUCERS),
        "joern dominance only",
        "covered, fix still flows",
    )
    plain = summary["ordinary"]
    present = ", ".join(f"{p} {plain[p]['with_present']} of {plain['examples']}" for p in PRODUCERS)
    ordinary = [
        f"Ordinary changes that received a flow (at least one Joern row with a flow): {ordinary_flow_text(plain)}. "
        f"Ordinary changes with a present annotation: {present}.",
    ]
    return ["## Readiness", "", READINESS_RULE, "", *_table(header, rows), *held, "", PATH_COVERAGE, "", *ordinary, ""]


def _fix_reading(entry: Entry) -> str | None:
    fix = entry.get("fix_check")
    if fix is None:
        return None
    reading = str(fix["fix_still_flows"])
    return f"{reading}: {'; '.join(fix['sinks'])}" if reading == "yes" and fix.get("sinks") else reading


def _families(summary: Mapping[str, Any]) -> list[str]:
    rows = []
    for family, languages in summary["by_family_language"].items():
        for language, cell in languages.items():
            counts = [cell[producer][state] for producer in PRODUCERS for state in (PRESENT, "empty", "failed")]
            rows.append((family, language, cell["examples"], cell["covered"], *counts))
    header = (
        "family",
        "language",
        "examples",
        "covered by any annotation",
        *(f"{producer} {state}" for producer in PRODUCERS for state in (PRESENT, "empty", "failed")),
    )
    return ["## Vulnerable examples by family and language", "", *_table(header, rows)]


def _examples(entries: Sequence[Entry]) -> list[str]:
    rows = []
    for entry in vulnerable(entries):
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
                ", ".join(covered_by(entry)) or "none",
                flows,
                dominance,
                decorator,
                _fix_reading(entry),
            )
        )
    header = (
        "case",
        "family",
        "language",
        "labelled rows",
        "trace",
        "joern",
        "covered by",
        "flows",
        "dominance answers",
        "guard is a decorator",
        "fix still flows",
    )
    rule = next((entry["decorators"]["how"] for entry in entries if "decorators" in entry), "")
    fix_rule = next((entry["fix_check"]["how"] for entry in entries if "fix_check" in entry), "")
    notes = [f"Guard is a decorator: {rule}.", "", f"Fix still flows (covered path examples only): {fix_rule}."]
    return ["## Vulnerable examples", "", *_table(header, rows), *notes, ""]


OPERATIONS_RULE = (
    "Per vulnerable example and producer, the operation each annotation that covers the labelled function names, so a "
    "person can read whether it is the vulnerable one (Amendment 18): Joern's dominance operation or flow sink with its "
    "file and line (for path, only flows cover), the trace's operation with its line and the function of its last hop."
)


def _operations(entries: Sequence[Entry]) -> list[str]:
    rows: list[tuple[object, ...]] = []
    for entry in vulnerable(entries):
        named = entry.get("covering_operations") or {}
        found = [(entry["case_id"], entry["family"], p, text) for p in PRODUCERS for text in named.get(p, [])]
        rows += found or [(entry["case_id"], entry["family"], "-", "none covers")]
    header = ("case", "family", "producer", "operation named")
    return ["## What the covering annotations name", "", OPERATIONS_RULE, "", *_table(header, rows)]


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


def _session_value(session: Mapping[str, Any], name: str, current_evidence: bool) -> object:
    if name not in session:
        return "not recorded" if not current_evidence else "missing"
    value = session[name]
    return "none" if name == "input_proof_path" and value is None else value


def _session_status(session: Mapping[str, Any], current_evidence: bool) -> str:
    if not current_evidence:
        return "legacy evidence"
    if not session["started"]:
        return "cache reuse" if session["answered_from_store"] else "not started"
    causes = set(session.get("causes") or {})
    complete = session["questions_started"] == session["questions_answered"]
    return "fresh success" if complete and causes == {"answered"} else "governed failure"


def _session_causes(session: Mapping[str, Any]) -> str:
    return ", ".join(f"{str(cause)[:200]} {count}" for cause, count in session.get("causes", {}).items()) or "-"


def _governed_session_row(name: str, session: Mapping[str, Any], current_evidence: bool) -> tuple[object, ...]:
    evidence = tuple(
        _session_value(session, field, current_evidence)
        for field in ("input_proof_path", "input_proof_bytes", "graph_bytes", "questions_started", "questions_answered")
    )
    return (
        name,
        session["build_language"],
        _session_status(session, current_evidence),
        session["rows"],
        session["answered_from_store"],
        "yes" if session["started"] else "no",
        evidence[0],
        evidence[1],
        _session_value(session, "source_bytes", current_evidence),
        *evidence[2:],
        session["startup_seconds"],
        session["query_seconds"],
        session["exit_statuses"] or "-",
        _session_causes(session),
    )


_GOVERNED_SESSION_HEADER = (
    "case",
    "build language",
    "status",
    "rows",
    "from the store",
    "started",
    "input proof",
    "proof bytes",
    "source bytes",
    "graph bytes",
    "questions started",
    "questions answered",
    "start-up s",
    "query s",
    "exit",
    "cause of its rows",
)


def _times(entries: Sequence[Entry], current_evidence: bool = False) -> list[str]:
    names = ("wall_seconds", "checkout_seconds", "compute_seconds", "trace_seconds", "joern_startup_seconds", "joern_query_seconds")
    measured = [(str(entry["case_id"]), entry) for entry in entries]
    measured += [(f"{entry['case_id']} {FIX_UNIT}", entry["fix_check"]) for entry in entries if "fix_check" in entry]
    rows = [(name, *(part["times"][time] for time in names)) for name, part in measured]
    units = [unit for entry in entries for unit in session_units(entry)]
    sessions = [_governed_session_row(*unit, current_evidence) for unit in units]
    lines = ["## Producer times", "", "Start-up once per engine session, apart from the query time (requirement 5.6).", ""]
    lines += ["The parts of a change overlap (its rows' time holds the trace's and the engine's); its wall time is apart.", ""]
    return [
        *lines,
        *_table(("case", "wall s", "checkout s", "rows s", "trace s", "joern start-up s", "joern query s"), rows),
        *_table(_GOVERNED_SESSION_HEADER, sessions),
    ]


def _cache(summary: Mapping[str, Any]) -> list[str]:
    rows = list(summary["cache"].items())
    fix = ", ".join(f"{state} {count}" for state, count in summary.get("fix_check_cache", {}).items()) or "none"
    lines = [f"Rows not stored: {summary['rows_not_stored']}.", "", f"Rows of the fixing-revision checks, by cache state: {fix}."]
    return ["## Joern cache", "", *_table(("state", "rows"), rows), *lines, ""]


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
        _operations(entries),
        _causes(summary),
        _ordinary(summary),
        _times(entries, current_evidence="census_contract_version" in record),
        _cache(summary),
        _rows(entries),
    )
    return "\n".join(line for section in sections for line in section)

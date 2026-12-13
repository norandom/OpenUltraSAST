"""Reading E0 (design.md, Amendment 18; tasks.md 4.4 (d)): the operation each covering annotation names, the change's
wall seconds, the engine sessions a run started with the cause of their rows, and the comparison of two runs.

The fixture book, its scripted engine and prover are `test_driver_e0`'s; no key is set and nothing reaches the network.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_driver_e0 import (  # noqa: F401  (fixture_book is a fixture)
    BookEngine,
    _commit,
    _git,
    _table_rows,
    by_case,
    fixture_book,
    run_e0,
)

from benchmarks.driver import e0, e0_change, e0_compare, e0_fix, e0_markdown, e0_operations, e0_report
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt.annotations import JOERN_CAUSES, engine_edge

TRACE_OPERATION = "operation read db.get line 8 (last hop handler)"
SINK = 'sink fs.readFileSync("/var/config/" + name, "utf8") file {path} line {line} method handler'


def test_readiness_with_no_examples_emits_no_empty_held_by_or_trailing_whitespace() -> None:
    summary = {
        "readiness": {
            "path": {
                "examples": 0,
                "covered": 0,
                "ready": False,
                "not_measured": 0,
                "by_producer": {"joern": 0},
                "not_covered": [],
                "dominance_only": 0,
                "fix_still_flows": {"covered": 0, "yes": 0, "no": 0, "not_measured": 0, "cases": {}},
            }
        },
        "ordinary": {
            "examples": 0,
            "trace": {"with_present": 0},
            "joern": {"with_present": 0},
            "with_flow": 0,
            "with_flow_cases": [],
        },
    }

    lines = e0_markdown._readiness(summary)

    assert "- path: not ready" in lines
    assert all(line == line.rstrip() for line in lines)


def test_the_report_prints_the_operation_each_covering_annotation_names(fixture_book):  # noqa: F811
    """So a person can read whether a covering annotation is about the vulnerable operation (Amendment 18)."""
    record, report, _ = run_e0(fixture_book)
    cases = by_case(record)
    assert cases["ac-py-decorator"]["covering_operations"] == {
        "trace": [TRACE_OPERATION],
        "joern": ["operation db.get(job_id) file ac_decorator.py line 8 method handler"],
    }
    # Path: a flow covers, and the operation it names is its sink with the sink's line.
    assert cases["path-py"]["covering_operations"] == {"trace": [], "joern": [SINK.format(path="path_one.py", line=6)]}
    # A dominance answer without a flow covers no path example, so it names nothing here.
    assert cases["path-ts-three"]["covering_operations"] == {"trace": [], "joern": []}
    assert "covering_operations" not in cases["ordinary-util.py"]
    assert "## What the covering annotations name" in report
    assert f"| ac-py-decorator | access_control | trace | {TRACE_OPERATION} |" in report
    assert "| ac-py-decorator | access_control | joern | operation db.get(job_id) file ac_decorator.py line 8 method handler |" in report
    assert "| path-ts-three | path | - | none covers |" in report


def _row(**columns):
    return {"path": "app.py", "line": 3, "label": 1, "provenance.joern.ok": True, "provenance.joern.bytes_read": 9, **columns}


def test_the_operations_are_read_from_the_rendered_answers_whatever_else_they_hold():
    trace = (
        "entry route boundary http_request access unknown\nhop 1 action call line none\n"
        "  guard path_guard scope statement line 67 relation all_paths effect throws\n"
        "operation privileged_action remix-handler line 66\nrequires path_guard\ndominating path_guard\nmissing none"
    )
    row = _row(**{"feature.trace.trace": [trace, trace], "provenance.trace.ok": True, "provenance.trace.bytes_read": 9})
    assert e0_operations.named(row, "trace", "access_control") == ["operation privileged_action remix-handler line 66 (last hop action)"]
    flow = "source req.query kind request\nstep 1 a.ts:h:4 [CALL] x\nsink open(p) file a.ts line 5 method h\nsanitizers none\nsanitized no"
    dominance = "operation Oauth2Application.query.filter(x) file s.py line 71 method open\nguard dominates no"
    joern = _row(**{"feature.joern.flows": [flow], "feature.joern.dominance": [dominance]})
    assert e0_operations.named(joern, "joern", "access_control") == [
        "operation Oauth2Application.query.filter(x) file s.py line 71 method open",
        "sink open(p) file a.ts line 5 method h",
    ]
    assert e0_operations.named(joern, "joern", "path") == ["sink open(p) file a.ts line 5 method h"]
    # An annotation that does not cover names nothing; a text of another shape is kept whole, on one line.
    assert e0_operations.named({**joern, "provenance.joern.ok": False}, "joern", "access_control") == []
    odd = _row(**{"feature.trace.trace": ["a trace\nof another shape"], "provenance.trace.ok": True, "provenance.trace.bytes_read": 9})
    assert e0_operations.named(odd, "trace", "access_control") == ["a trace / of another shape"]


def test_the_progress_line_prints_the_changes_wall_seconds_not_the_sum_of_its_parts():
    """The parts overlap (the rows' time holds the trace and the engine times), so their sum is no time at all."""
    entry = {
        "case_id": "c1",
        "rows": [],
        "times": {
            "wall_seconds": 12.0,
            "checkout_seconds": 1.0,
            "compute_seconds": 10.0,
            "trace_seconds": 4.0,
            "joern_startup_seconds": 5.0,
            "joern_query_seconds": 1.0,
        },
    }
    assert e0._progress(entry) == "c1: 0 rows, 12.0 s"


def test_each_change_records_its_wall_seconds(fixture_book, capsys):  # noqa: F811
    record, _, _ = run_e0(fixture_book)
    for entry in record["changes"]:
        times = entry["times"]
        assert times["wall_seconds"] >= times["checkout_seconds"] + times["compute_seconds"] - 0.01
    printed = capsys.readouterr().out.splitlines()
    first = record["changes"][0]
    assert f"{first['case_id']}: {len(first['rows'])} rows" in printed[0] and printed[0].endswith(f"{first['times']['wall_seconds']:.1f} s")


def resolving(fixture, monkeypatch, exit_on=()):
    """The fixture's engine with every asked function resolved, so that no row fails unless `exit_on` names its file:
    what these tests read does not depend on whether a deterministic failure is stored (part (b) stores none)."""
    monkeypatch.setattr(engine_edge, "_engine_call", BookEngine(fixture["stubs"], unresolved=(), exit_on=exit_on))


def test_the_record_lists_the_sessions_the_run_started_with_the_cause_of_their_rows(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch, exit_on=("src/ac_two.ts",))
    record, report, _ = run_e0(fixture_book)
    sessions = record["summary"]["engine_sessions"]
    # Twelve at the heads, three at the fixing revisions of the covered path examples (Amendment 19).
    assert sessions["started"] == 15
    assert sessions["by_revision"] == {"head": 12, "fixing_revision": 3}
    assert sessions["by_cause"] == {"answered": 14, "engine_exit_1": 1}
    (failed,) = by_case(record)["ac-ts-two"]["sessions"]
    assert failed["started"] and failed["causes"] == {"engine_exit_1": 1}
    session_text = "15 total (head 12, fixing revision 3), by the recorded cause of their rows: answered 14, engine_exit_1 1"
    assert f"- engine sessions started: {session_text}" in report
    assert f"engine sessions started: {session_text}" in capsys.readouterr().out
    assert {
        "case_id": "path-py (fixing revision)",
        "build_language": "python",
        "cause": "answered",
        "revision": "fixing_revision",
    } in sessions["sessions"]


def test_a_new_measurement_record_names_the_current_census_contract(fixture_book):  # noqa: F811
    record, _, _ = run_e0(fixture_book)
    assert record["census_contract_version"] == CENSUS_CONTRACT_VERSION


def test_session_evidence_is_aggregated_deterministically_without_hiding_failures():
    rows = [
        {
            "cache": "miss",
            "ok": True,
            "reason": None,
            "exit_status": 0,
            "startup_seconds": 4.0,
            "query_seconds": 1.25,
            "bytes_read": 80,
            "input_proof_path": "z.py",
            "input_proof_bytes": 20,
            "graph_bytes": 300,
            "questions_started": 2,
            "questions_answered": 2,
        },
        {
            "cache": "miss",
            "ok": False,
            "reason": "engine_failure: census_contract_missing_field",
            "statement": "engine failed",
            "exit_status": 0,
            "startup_seconds": 4.0,
            "query_seconds": 2.5,
            "bytes_read": 120,
            "input_proof_path": "a.py",
            "input_proof_bytes": 40,
            "graph_bytes": 250,
            "questions_started": 1,
            "questions_answered": 0,
        },
        {
            "cache": "hit",
            "ok": True,
            "reason": None,
            "exit_status": None,
            "startup_seconds": 0.0,
            "query_seconds": 0.0,
            "bytes_read": 10,
            "input_proof_path": None,
            "input_proof_bytes": 0,
            "graph_bytes": 0,
            "questions_started": 0,
            "questions_answered": 0,
        },
    ]

    session = e0_change._session("python", rows)

    assert session["input_proof_path"] == "a.py"
    assert session["input_proof_bytes"] == 40
    assert session["source_bytes"] == 120
    assert session["graph_bytes"] == 300
    assert session["questions_started"] == 3
    assert session["questions_answered"] == 2
    assert session["startup_seconds"] == 4.0 and session["query_seconds"] == 3.75
    assert session["exit_statuses"] == [0]
    assert session["causes"] == {"answered": 1, "engine_failure": 1}


def _report_session(**updates):
    return {
        "build_language": "python",
        "rows": 1,
        "answered_from_store": 0,
        "started": True,
        "startup_seconds": 4.0,
        "query_seconds": 1.0,
        "exit_statuses": [0],
        "input_proof_path": "app.py",
        "input_proof_bytes": 20,
        "source_bytes": 40,
        "graph_bytes": 200,
        "questions_started": 2,
        "questions_answered": 2,
        "causes": {"answered": 1},
        **updates,
    }


def _report_entry(case_id, session):
    names = ("wall_seconds", "checkout_seconds", "compute_seconds", "trace_seconds", "joern_startup_seconds", "joern_query_seconds")
    return {"case_id": case_id, "sessions": [session], "times": dict.fromkeys(names, 0.0)}


def test_current_report_distinguishes_fresh_success_failure_and_cache_reuse():
    failed = _report_session(questions_started=1, questions_answered=0, causes={"census_contract_missing_field": 1})
    cached = _report_session(
        answered_from_store=1,
        started=False,
        startup_seconds=0.0,
        query_seconds=0.0,
        exit_statuses=[],
        input_proof_path=None,
        input_proof_bytes=0,
        source_bytes=0,
        graph_bytes=0,
        questions_started=0,
        questions_answered=0,
        causes={},
    )
    report = "\n".join(
        e0_markdown._times(
            [_report_entry("success", _report_session()), _report_entry("failed", failed), _report_entry("cache", cached)],
            current_evidence=True,
        )
    )

    assert "| success | python | fresh success | 1 | 0 | yes | app.py | 20 | 40 | 200 | 2 | 2 | 4.0 | 1.0 | [0] | answered 1 |" in report
    assert (
        "| failed | python | governed failure | 1 | 0 | yes | app.py | 20 | 40 | 200 | 1 | 0 | "
        "4.0 | 1.0 | [0] | census_contract_missing_field 1 |" in report
    )
    assert "| cache | python | cache reuse | 1 | 1 | no | none | 0 | 0 | 0 | 0 | 0 | 0.0 | 0.0 | - | - |" in report


def test_legacy_report_marks_unrecorded_evidence_instead_of_inventing_zeroes():
    legacy = {
        "build_language": "python",
        "rows": 1,
        "answered_from_store": 0,
        "started": True,
        "startup_seconds": 4.0,
        "query_seconds": 1.0,
        "exit_statuses": [0],
        "source_bytes": 40,
        "causes": {"answered": 1},
    }
    report = "\n".join(e0_markdown._times([_report_entry("legacy", legacy)], current_evidence=False))

    assert (
        "| legacy | python | legacy evidence | 1 | 0 | yes | not recorded | not recorded | 40 | not recorded | "
        "not recorded | not recorded | 4.0 | 1.0 | [0] | answered 1 |" in report
    )
    legacy.pop("source_bytes")
    report_without_source = "\n".join(e0_markdown._times([_report_entry("legacy", legacy)], current_evidence=False))
    assert "| not recorded | not recorded | not recorded | not recorded | not recorded |" in report_without_source


def test_report_bounds_session_cause_codes():
    cause = "x" * 240
    report = "\n".join(e0_markdown._times([_report_entry("failed", _report_session(causes={cause: 1}))], current_evidence=True))

    assert f"{'x' * 200} 1" in report
    assert "x" * 201 not in report


def test_a_second_run_reads_the_sessions_it_rebuilt_and_why(fixture_book, monkeypatch):  # noqa: F811
    resolving(fixture_book, monkeypatch, exit_on=("src/ac_two.ts",))
    run_e0(fixture_book, "first")
    second, report, _ = run_e0(fixture_book, "second")
    # The failed row was not stored, so its session is rebuilt, and the record says why; every other row is served.
    assert second["summary"]["engine_sessions"]["started"] == 1
    assert second["summary"]["engine_sessions"]["by_revision"] == {"head": 1, "fixing_revision": 0}
    assert second["summary"]["engine_sessions"]["by_cause"] == {"engine_exit_1": 1}
    assert (
        "- engine sessions started: 1 total (head 1, fixing revision 0), by the recorded cause of their rows: engine_exit_1 1"
    ) in report


def _entry(rows, sessions):
    return {"kind": "vulnerability", "case_id": "c", "family": "path", "language": "python", "rows": rows, "sessions": sessions}


def test_the_causes_and_the_sessions_group_by_whatever_reason_codes_come():
    """No closed list of its own: a reason code part (b) adds, such as "engine out of memory", is grouped as it comes."""
    reason = "engine out of memory: java.lang.OutOfMemoryError: Java heap space"
    labelled = {
        "trace": {"state": "failed", "statement": "to be read", "reason": None, "covered": False},
        "joern": {"state": "failed", "statement": "engine out of memory", "reason": reason, "covered": False},
    }
    session = {"build_language": "python", "started": True, "startup_seconds": 9.0, "causes": {"engine out of memory": 1}}
    entry = {**_entry([], [session]), "labelled": labelled}
    (group,) = e0_report.causes([entry])["joern"]
    assert (group["statement"], group["reason"], group["cases"]) == ("engine out of memory", "engine out of memory", ["c"])
    assert e0_report.engine_sessions([entry]) == {
        "started": 1,
        "by_revision": {"head": 1, "fixing_revision": 0},
        "by_cause": {"engine out of memory": 1},
        "sessions": [{"case_id": "c", "build_language": "python", "cause": "engine out of memory", "revision": "head"}],
    }


def test_session_text_prefers_structured_revision_and_reads_legacy_names():
    structured = {
        "started": 2,
        "by_cause": {"answered": 2},
        "sessions": [
            {"case_id": "misleading (fixing revision)", "build_language": "python", "cause": "answered", "revision": "head"},
            {"case_id": "plain", "build_language": "python", "cause": "answered", "revision": "head"},
        ],
    }
    assert e0_report.by_cause_text(structured) == ("2 total (head 2, fixing revision 0), by the recorded cause of their rows: answered 2")

    legacy = {
        "started": 2,
        "by_cause": {"answered": 2},
        "sessions": [
            {"case_id": "plain", "build_language": "python", "cause": "answered"},
            {"case_id": "plain (fixing revision)", "build_language": "python", "cause": "answered"},
        ],
    }
    assert e0_report.by_cause_text(legacy) == ("2 total (head 1, fixing revision 1), by the recorded cause of their rows: answered 2")


@pytest.mark.parametrize(
    ("started", "by_revision", "sessions", "split"),
    [
        (
            1,
            None,
            [
                {"case_id": "head", "revision": "head"},
                {"case_id": "fix (fixing revision)"},
            ],
            "1 total (head 0, fixing revision 1)",
        ),
        (1, None, [{"case_id": "head-1"}, {"case_id": "head-2"}], "1 total (head 1, fixing revision 0)"),
        (3, None, [{"case_id": "fix", "revision": "fixing_revision"}], "3 total (head 2, fixing revision 1)"),
        (2, {"head": 2, "fixing_revision": 0}, [{"case_id": "fix", "revision": "fixing_revision"}], "2 total (head 2, fixing revision 0)"),
        (1, {"head": 1, "fixing_revision": 1}, [], "1 total (head 0, fixing revision 1)"),
        (2, {"fixing_revision": 1}, [], "2 total (head 1, fixing revision 1)"),
        (3, {"head": 4, "fixing_revision": 1}, [{"case_id": "head"}], "3 total (head 2, fixing revision 1)"),
        (1, {"head": 2, "fixing_revision": -1}, [], "1 total (head 1, fixing revision 0)"),
    ],
    ids=(
        "overfull-head-and-fix-detail",
        "overfull-head-detail",
        "underfull-fix-detail",
        "coherent-aggregate-wins",
        "aggregate-sum-mismatch",
        "partial-fix-aggregate",
        "mismatch-keeps-fix-evidence",
        "negative-fix-is-not-evidence",
    ),
)
def test_session_text_normalizes_partial_or_incoherent_revision_detail(started, by_revision, sessions, split):
    summary = {"started": started, "by_cause": {}, "sessions": sessions}
    if by_revision is not None:
        summary["by_revision"] = by_revision
    text = e0_report.by_cause_text(summary)
    assert text == split
    head, fixing = (int(value) for value in text.removeprefix(f"{started} total (head ").removesuffix(")").split(", fixing revision "))
    assert head >= 0 and fixing >= 0 and head + fixing == started


# ---- the comparison of two runs (requirement 5.7 for answered rows; Amendment 18) ----


def _records(fixture, *names, store="store"):
    return [run_e0(fixture, name, store_name=store)[2] / "e0-record.json" for name in names]


def test_two_runs_on_one_store_compare_equal(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 0
    out = capsys.readouterr().out
    assert "annotation digest of the run: equal" in out
    assert "ac-py-decorator: annotation digest equal" in out
    rows = sum(len(entry["rows"]) for entry in json.loads(second.read_text())["changes"])
    assert f"rows served from the store in run 2: {rows} of {rows}" in out
    assert "engine sessions rebuilt in run 2: 0 total (head 0, fixing revision 0)" in out and "  rebuilt:" not in out
    assert "every answered row of run 1 was served from the store in run 2 with equal bytes" in out
    assert "every trace annotation of run 1 is equal in run 2" in out
    assert "run 2 gives the annotations of run 1 byte for byte" in out


def test_a_run_on_another_store_is_not_served_and_the_comparison_says_which_rows(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch)
    (first,) = _records(fixture_book, "first")
    (other,) = _records(fixture_book, "other", store="fresh")
    capsys.readouterr()
    assert e0_compare.main([str(first), str(other.parent)]) == 1  # a record or the run's out directory
    out = capsys.readouterr().out
    assert "rows served from the store in run 2: 0 of" in out
    assert (
        "engine sessions rebuilt in run 2: 15 total (head 12, fixing revision 3), by the recorded cause of their rows: answered 15"
    ) in out
    assert "  rebuilt: path-py (fixing revision), build language python, cause answered" in out
    assert "path-py (fixing revision) path_one.py:4: answered in run 1, not served from the store in run 2 (cache stored)" in out
    assert "ac-py-decorator ac_decorator.py:7: answered in run 1, not served from the store in run 2 (cache stored)" in out
    assert "  rebuilt: ac-py-decorator, build language python, cause answered" in out
    assert "NOT every answered row of run 1 was served from the store in run 2" in out


def test_equal_keys_with_other_bytes_fail_the_comparison(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    record = json.loads(second.read_text())
    row = next(row for entry in record["changes"] for row in entry["rows"] if row["joern"]["ok"])
    row["joern"]["annotation_digest"] = "00" * 32
    second.write_text(json.dumps(record))
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 1
    assert "served from the store in run 2 with other bytes" in capsys.readouterr().out


def test_a_record_without_row_digests_cannot_prove_equal_bytes(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    record = json.loads(first.read_text())
    for entry in record["changes"]:
        for row in entry["rows"]:
            row["joern"].pop("annotation_digest")
    first.write_text(json.dumps(record))
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 1
    assert "holds no annotation digest per row" in capsys.readouterr().out


def _edited(path, edit):
    record = json.loads(path.read_text())
    edit(record)
    path.write_text(json.dumps(record))


def _set(record, part, name, value):
    if value is None:
        record[part].pop(name)
    else:
        record[part][name] = value


@pytest.mark.parametrize(
    ("part", "name", "value", "said"),
    [
        ("book", "digest", "ab" * 32, "of two books"),
        ("image", "stamp_digest", "cd" * 32, "of two engines"),
        ("image", "stamp_digest", None, "of two engines"),
    ],
    ids=["book", "engine", "engine-absent"],
)
def test_two_runs_of_two_books_or_two_engines_are_not_compared(fixture_book, monkeypatch, capsys, part, name, value, said):  # noqa: F811
    """Requirement 1.7 (no comparison across two book digests) and 5.7 (the second run is on the unchanged book, and
    on the engine the store's keys carry): the comparison refuses and exits with its "cannot compare" status."""
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    _edited(second, lambda record: _set(record, part, name, value))
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == e0_compare.CANNOT_COMPARE == 2
    captured = capsys.readouterr()
    assert f"E0 compare: cannot compare: the two runs are {said}" in captured.err
    assert "every answered row" not in captured.out


def test_a_row_whose_trace_annotation_differs_fails_the_comparison(fixture_book, monkeypatch, capsys):  # noqa: F811
    """Trace rows are recomputed each run, never served from a store: equal bytes is the test, for every row in both."""
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    changed = {}

    def edit(record):
        entry = next(entry for entry in record["changes"] if entry["case_id"] == "ordinary-util.py")
        entry["rows"][0]["trace"]["annotation_digest"] = "00" * 32
        changed.update(path=entry["rows"][0]["path"], line=entry["rows"][0]["line"])

    _edited(second, edit)
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 1
    out = capsys.readouterr().out
    assert f"ordinary-util.py {changed['path']}:{changed['line']}: trace annotation differs in run 2" in out
    # Every answered Joern row was served with equal bytes; the trace row alone fails the comparison.
    assert "every answered row of run 1 was served from the store in run 2 with equal bytes" in out
    assert "NOT every trace annotation of run 1 is equal in run 2" in out
    assert "verdict: run 2 does NOT give the annotations of run 1 byte for byte" in out
    assert "annotation digest of the run: equal" in out


def test_a_run_whose_annotation_digest_differs_fails_the_comparison(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    _edited(second, lambda record: record["summary"].update(annotation_digest="00" * 32))
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 1
    out = capsys.readouterr().out
    assert "annotation digest of the run: differs" in out
    assert "the annotation digest of the run differs between the two runs" in out
    assert "run 2 does NOT give the annotations of run 1 byte for byte" in out


class FailingEngine(BookEngine):
    """The fixture's engine, every function resolved, with the dominance question of one file failing as a real
    engine fails: exit status 1, the JVM out of memory, or killed at its ceiling."""

    def __init__(self, stubs, failure, failing="src/ac_two.ts"):
        super().__init__(stubs, unresolved=())
        self.failure, self.failing = failure, failing

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if any(part.endswith("dominance.sc") for part in parts) and f"file={self.failing}" in parts:
            if self.failure == "timeout":
                raise subprocess.TimeoutExpired(command, kwargs.get("timeout") or 1)
            stderr = "java.lang.OutOfMemoryError: Java heap space" if self.failure == "out-of-memory" else "Exception in thread main"
            return subprocess.CompletedProcess(command, 1, "", stderr)
        return super().__call__(command, **kwargs)


class DroppedFileEngine(BookEngine):
    """The fixture engine with one real E0 session built over an incomplete graph."""

    def __init__(self, stubs):
        super().__init__(stubs, unresolved=())

    def __call__(self, command, **kwargs):
        done = super().__call__(command, **kwargs)
        parts = [str(part) for part in command]
        if any(part.endswith(".sc") for part in parts):
            return done
        roots = [Path(part) for part in parts[1:] if not part.startswith("-") and Path(part).is_dir()]
        # This is the unique fixture revision for ac-ts-two: ac_two has landed, path_one has not.
        if any((root / "src/ac_two.ts").is_file() and not (root / "src/path_one.ts").exists() for root in roots):
            warning = "WARN  AstCreationPass   Failed to process '/case/other.ts'\n"
            return subprocess.CompletedProcess(done.args, done.returncode, warning, done.stderr)
        return done


@pytest.mark.parametrize(
    ("failure", "cause"),
    [("exit-1", "engine_exit_1"), ("out-of-memory", "engine_out_of_memory"), ("timeout", "engine_timeout")],
)
def test_a_second_run_rebuilds_only_the_failed_session_and_compares_equal(fixture_book, monkeypatch, capsys, failure, cause):  # noqa: F811
    """The second-run statement under Amendment 18: no failed build or question is stored, so run 2 rebuilds exactly
    the session that failed, and every answered row of run 1 comes back from the store with equal bytes."""
    monkeypatch.setattr(engine_edge, "_engine_call", FailingEngine(fixture_book["stubs"], failure))
    first, second = _records(fixture_book, "first", "second")
    run1, run2 = (json.loads(path.read_text()) for path in (first, second))
    (failed,) = by_case(run1)["ac-ts-two"]["rows"]
    assert failed["joern"]["ok"] is False and e0_report.reason_code(failed["joern"]["reason"]) == cause
    assert run2["summary"]["engine_sessions"]["sessions"] == [
        {"case_id": "ac-ts-two", "build_language": "javascript", "cause": cause, "revision": "head"}
    ]
    assert run2["summary"]["engine_sessions"]["by_revision"] == {"head": 1, "fixing_revision": 0}
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 0
    out = capsys.readouterr().out
    assert (f"engine sessions rebuilt in run 2: 1 total (head 1, fixing revision 0), by the recorded cause of their rows: {cause} 1") in out
    assert f"  rebuilt: ac-ts-two, build language javascript, cause {cause}" in out
    rows = sum(len(entry["rows"]) for entry in run2["changes"])
    assert f"rows served from the store in run 2: {rows - 1} of {rows}" in out
    assert "every answered row of run 1 was served from the store in run 2 with equal bytes" in out
    assert "every trace annotation of run 1 is equal in run 2" in out
    assert "run 2 gives the annotations of run 1 byte for byte" in out


def test_a_failed_session_that_answers_when_rebuilt_is_listed_and_does_not_fail_the_comparison(fixture_book, monkeypatch, capsys):  # noqa: F811
    """Amendment 18: requirement 5.7 is read for answered rows. A row that failed in run 1 was never stored, and a
    failure of the engine depends on the machine (memory, time): rebuilt with another outcome, it is listed by name with
    both outcomes and counted in the verdict, and the comparison holds."""
    monkeypatch.setattr(engine_edge, "_engine_call", FailingEngine(fixture_book["stubs"], "exit-1"))
    (first,) = _records(fixture_book, "first")
    resolving(fixture_book, monkeypatch)
    (second,) = _records(fixture_book, "second")
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 0
    out = capsys.readouterr().out
    assert "  ac-ts-two src/ac_two.ts:3: failed in run 1 (engine_exit_1), rebuilt in run 2: answered" in out
    assert "  ac-ts-two: annotation digest differs only through rebuilt rows" in out
    assert "annotation digest of the run: differs only through 1 rebuilt row" in out
    assert "the annotation digest of the run differs between the two runs only through 1 rebuilt row" in out
    assert "every answered row of run 1 was served from the store in run 2 with equal bytes" in out
    assert "rows that failed in run 1 and were rebuilt in run 2 with another outcome: 1 (listed above)" in out
    assert out.rstrip().endswith(
        "verdict: run 2 gives the answered annotations of run 1 byte for byte; 1 row that failed in run 1 was rebuilt with another outcome"
    )


def test_an_unclean_engine_row_is_a_rebuilt_failure_not_an_answered_row(fixture_book, monkeypatch, capsys):  # noqa: F811
    """Amendment 23: a real degraded producer session stays outside the comparator's answered set."""
    monkeypatch.setattr(engine_edge, "_engine_call", DroppedFileEngine(fixture_book["stubs"]))
    first, second = _records(fixture_book, "first", "second")
    run1, run2 = (json.loads(path.read_text()) for path in (first, second))
    for record in (run1, run2):
        (row,) = by_case(record)["ac-ts-two"]["rows"]
        assert row["joern"] == {
            **row["joern"],
            "ok": False,
            "state": "failed",
            "statement": "engine work degraded",
            "reason": "graph_incomplete: frontend dropped 1 source file",
            "cache": "not_stored",
        }
        assert row["joern"]["bytes_read"] > 0
        assert row["joern"]["exit_status"] == 0
    assert run2["summary"]["engine_sessions"]["started"] == 1
    assert run2["summary"]["engine_sessions"]["by_revision"] == {"head": 1, "fixing_revision": 0}
    assert run2["summary"]["engine_sessions"]["by_cause"] == {"graph_incomplete": 1}
    assert run2["summary"]["engine_sessions"]["sessions"] == [
        {"case_id": "ac-ts-two", "build_language": "javascript", "cause": "graph_incomplete", "revision": "head"}
    ]
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 0
    out = capsys.readouterr().out
    assert "answered rows of run 1:" in out
    assert (
        "engine sessions rebuilt in run 2: 1 total (head 1, fixing revision 0), by the recorded cause of their rows: graph_incomplete 1"
    ) in out
    assert "  rebuilt: ac-ts-two, build language javascript, cause graph_incomplete" in out
    assert "ac-ts-two src/ac_two.ts:3: answered in run 1" not in out
    assert "every answered row of run 1 was served from the store in run 2 with equal bytes" in out
    assert "verdict: run 2 gives the annotations of run 1 byte for byte" in out


def _answered_row_fails(record):
    """Run 2 as a second run records an answered row of run 1 that it rebuilt and that failed (the store lost it)."""
    entry = next(entry for entry in record["changes"] if entry["case_id"] == "ac-ts-two")
    (row,) = entry["rows"]
    row["joern"].update(ok=False, cache="not_stored", state="failed", reason="engine_out_of_memory: heap", annotation_digest="11" * 32)
    entry["annotation_digest"] = "22" * 32
    record["summary"]["annotation_digest"] = "33" * 32


def test_an_answered_row_of_run_1_that_fails_in_run_2_fails_the_comparison(fixture_book, monkeypatch, capsys):  # noqa: F811
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    _edited(second, _answered_row_fails)
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 1
    out = capsys.readouterr().out
    assert "  ac-ts-two src/ac_two.ts:3: answered in run 1, not served from the store in run 2 (cache not_stored)" in out
    assert "  ac-ts-two: annotation digest differs" in out and "ac-ts-two: annotation digest differs only" not in out
    assert "annotation digest of the run: differs, not only through rebuilt rows" in out
    assert "NOT every answered row of run 1 was served from the store in run 2" in out
    assert "rows that failed in run 1 and were rebuilt in run 2 with another outcome: 0" in out
    assert "verdict: run 2 does NOT give the annotations of run 1 byte for byte" in out


def test_a_row_of_the_fixing_revision_check_is_compared_like_any_other(fixture_book, monkeypatch, capsys):  # noqa: F811
    """The fixing-revision check keeps its own digest and rows (Amendment 19), which the comparison reads too."""
    resolving(fixture_book, monkeypatch)
    first, second = _records(fixture_book, "first", "second")
    capsys.readouterr()
    assert e0_compare.main([str(first), str(second)]) == 0
    out = capsys.readouterr().out
    assert "  path-py (fixing revision): annotation digest equal" in out
    assert "rows of the fixing-revision checks served from the store in run 2: 3 of 3" in out

    def edit(record):
        entry = next(entry for entry in record["changes"] if entry["case_id"] == "path-py")
        entry["fix_check"]["rows"][0]["joern"]["annotation_digest"] = "00" * 32
        entry["fix_check"]["annotation_digest"] = "00" * 32

    _edited(second, edit)
    assert e0_compare.main([str(first), str(second)]) == 1
    out = capsys.readouterr().out
    assert "  path-py (fixing revision) path_one.py:4: answered in run 1, served from the store in run 2 with other bytes" in out
    assert "  path-py (fixing revision): annotation digest differs" in out
    # The change's own digest and the run's are those of the heads: the side reading changes neither.
    assert "annotation digest of the run: equal" in out and "  path-py: annotation digest equal" in out


def test_an_unreadable_record_is_refused(tmp_path, capsys):
    (tmp_path / "e0-record.json").write_text("not json")
    assert e0_compare.main([str(tmp_path), str(tmp_path / "absent")]) == e0_compare.CANNOT_COMPARE
    assert "cannot read" in capsys.readouterr().err


def _minimal_comparable_record():
    names = ("book", "engine", "code", "run", "change", "trace", "joern", "key")
    digests = {name: character * 64 for name, character in zip(names, "12345678", strict=True)}
    row = {
        "path": "app.py",
        "line": 3,
        "trace": {"annotation_digest": digests["trace"]},
        "joern": {"annotation_digest": digests["joern"], "ok": True, "cache": "hit", "cache_key": digests["key"]},
    }
    return {
        "book": {"digest": digests["book"]},
        "image": {"stamp_digest": digests["engine"], "code_digest": digests["code"]},
        "changes": [{"case_id": "case", "annotation_digest": digests["change"], "rows": [row], "sessions": []}],
        "summary": {
            "annotation_digest": digests["run"],
            "engine_sessions": {"started": 0, "by_cause": {}, "sessions": []},
        },
        "engine_processes": {"total": 0},
    }


def _current_session(**updates):
    return {
        "build_language": "python",
        "rows": 1,
        "answered_from_store": 0,
        "started": True,
        "startup_seconds": 4.0,
        "query_seconds": 1.0,
        "exit_statuses": [0],
        "input_proof_path": "app.py",
        "input_proof_bytes": 20,
        "source_bytes": 40,
        "graph_bytes": 200,
        "questions_started": 2,
        "questions_answered": 1,
        "causes": {"engine_failure": 1},
        **updates,
    }


def _current_comparable_record():
    record = _minimal_comparable_record()
    record["census_contract_version"] = CENSUS_CONTRACT_VERSION
    record["changes"][0]["sessions"] = [_current_session()]
    return record


def test_current_and_legacy_measurement_records_load_without_migrating_legacy_data(tmp_path):
    current = _write_record(tmp_path / "current.json", _current_comparable_record())
    legacy = _write_record(tmp_path / "legacy.json", _minimal_comparable_record())

    assert e0_compare.load(current)["census_contract_version"] == CENSUS_CONTRACT_VERSION
    assert "census_contract_version" not in e0_compare.load(legacy)


@pytest.mark.parametrize(
    "missing",
    ["input_proof_path", "input_proof_bytes", "source_bytes", "graph_bytes", "questions_started", "questions_answered"],
)
def test_current_records_require_the_complete_session_evidence(tmp_path, missing):
    record = _current_comparable_record()
    record["changes"][0]["sessions"][0].pop(missing)
    path = _write_record(tmp_path / f"missing-{missing}.json", record)

    with pytest.raises(e0_compare.CannotCompare, match=rf"sessions\[0\] holds no .*{missing}"):
        e0_compare.load(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("input_proof_path", ""),
        ("input_proof_bytes", -1),
        ("source_bytes", True),
        ("graph_bytes", -1),
        ("questions_started", 0),
        ("questions_answered", 3),
    ],
)
def test_current_records_validate_session_evidence_invariants(tmp_path, field, value):
    record = _current_comparable_record()
    record["changes"][0]["sessions"][0][field] = value
    path = _write_record(tmp_path / f"invalid-{field}.json", record)

    with pytest.raises(e0_compare.CannotCompare):
        e0_compare.load(path)


def test_unsupported_and_mixed_census_contract_records_cannot_be_compared(tmp_path):
    unsupported = _current_comparable_record()
    unsupported["census_contract_version"] = CENSUS_CONTRACT_VERSION + "-future"
    path = _write_record(tmp_path / "unsupported.json", unsupported)
    with pytest.raises(e0_compare.CannotCompare, match="census_contract_version"):
        e0_compare.load(path)

    with pytest.raises(e0_compare.CannotCompare, match="census contract"):
        e0_compare.comparable(_current_comparable_record(), _minimal_comparable_record())


def _write_record(path, record):
    path.write_text(json.dumps(record))
    return path


def _summary_session(**updates):
    return {"case_id": "case", "build_language": "python", "cause": "answered", **updates}


def test_the_command_refuses_a_structurally_malformed_summary_without_a_traceback(tmp_path):
    first = _minimal_comparable_record()
    first["summary"] = []
    one = _write_record(tmp_path / "one.json", first)
    two = _write_record(tmp_path / "two.json", _minimal_comparable_record())

    completed = subprocess.run(
        [sys.executable, "-m", "benchmarks.driver.e0_compare", str(one), str(two)],
        capture_output=True,
        check=False,
        text=True,
    )

    assert completed.returncode == e0_compare.CANNOT_COMPARE
    assert completed.stdout == ""
    assert completed.stderr == f"E0 compare: cannot read an E0 record at {one}: summary must be an object\n"
    assert "Traceback" not in completed.stderr


@pytest.mark.parametrize(
    ("part", "prepare", "said"),
    [
        (
            "nonfinite-line",
            lambda record: json.dumps(record).replace('"line": 3', '"line": 1e309'),
            "changes[0].rows[0].line must be an integer",
        ),
        (
            "cache-object",
            lambda record: json.dumps(record).replace('"cache": "hit"', '"cache": {"payload": "DO_NOT_ECHO"}'),
            "changes[0].rows[0].joern.cache must be a string",
        ),
    ],
)
def test_the_command_refuses_malformed_consumed_leaves_with_a_bounded_message(tmp_path, part, prepare, said):
    one = tmp_path / f"{part}.json"
    one.write_text(prepare(_minimal_comparable_record()))
    two = _write_record(tmp_path / "valid.json", _minimal_comparable_record())

    completed = subprocess.run(
        [sys.executable, "-m", "benchmarks.driver.e0_compare", str(one), str(two)],
        capture_output=True,
        check=False,
        text=True,
    )

    assert completed.returncode == e0_compare.CANNOT_COMPARE
    assert completed.stdout == ""
    assert completed.stderr == f"E0 compare: cannot read an E0 record at {one}: {said}\n"
    assert len(completed.stderr) < 512
    assert "DO_NOT_ECHO" not in completed.stderr
    assert "Traceback" not in completed.stderr


@pytest.mark.parametrize("part", ["book", "engine", "cache"])
def test_the_command_refuses_oversized_consumed_strings_without_disclosing_them(tmp_path, part):
    first, second = (_minimal_comparable_record() for _ in range(2))
    marker = "DO_NOT_DISCLOSE_" * 8000
    if part == "book":
        first["book"]["digest"] = marker
    elif part == "engine":
        first["image"]["stamp_digest"] = marker
    else:
        second["changes"][0]["rows"][0]["joern"]["cache"] = marker
    one = _write_record(tmp_path / "one.json", first)
    two = _write_record(tmp_path / "two.json", second)

    completed = subprocess.run(
        [sys.executable, "-m", "benchmarks.driver.e0_compare", str(one), str(two)],
        capture_output=True,
        check=False,
        text=True,
    )

    assert completed.returncode == e0_compare.CANNOT_COMPARE
    assert completed.stdout == ""
    assert len(completed.stderr) < 512
    assert completed.stderr.startswith("E0 compare: cannot read an E0 record at ")
    assert marker[:40] not in completed.stderr
    assert "Traceback" not in completed.stderr


@pytest.mark.parametrize("cause_map", ["summary", "fallback"])
@pytest.mark.parametrize("malformation", ["oversized", "multiline", "empty"])
def test_the_command_refuses_unsafe_cause_count_keys_without_disclosing_them(tmp_path, cause_map, malformation):
    first = _minimal_comparable_record()
    marker = "DO_NOT_DISCLOSE_" * 8000
    injected_line = "INJECTED_E0_LINE"
    bad_key = {
        "oversized": marker,
        "multiline": f"answered\n{injected_line}\x00",
        "empty": "",
    }[malformation]
    if cause_map == "summary":
        first["summary"]["engine_sessions"]["by_cause"] = {bad_key: 1}
        location = "summary.engine_sessions.by_cause"
    else:
        first["summary"].pop("engine_sessions")
        first["changes"][0]["sessions"] = [{"build_language": "python", "started": True, "causes": {bad_key: 1}}]
        location = "changes[0].sessions[0].causes"
    one = _write_record(tmp_path / f"{cause_map}-{malformation}.json", first)
    two = _write_record(tmp_path / "valid.json", _minimal_comparable_record())

    completed = subprocess.run(
        [sys.executable, "-m", "benchmarks.driver.e0_compare", str(one), str(two)],
        capture_output=True,
        check=False,
        text=True,
    )

    assert completed.returncode == e0_compare.CANNOT_COMPARE
    assert completed.stdout == ""
    assert completed.stderr == (
        f"E0 compare: cannot read an E0 record at {one}: {location} keys must be a non-empty single-line string of at most 300 characters\n"
    )
    assert len(completed.stderr) < 512
    assert marker[:40] not in completed.stderr
    assert injected_line not in completed.stderr
    assert "Traceback" not in completed.stderr


@pytest.mark.parametrize(
    ("part", "edit", "said"),
    [
        ("summary", lambda record: record.update(summary=[]), "summary must be an object"),
        ("row", lambda record: record["changes"][0]["rows"].__setitem__(0, []), "changes[0].rows[0] must be an object"),
        (
            "session",
            lambda record: record["summary"]["engine_sessions"].update(sessions=[[]]),
            "summary.engine_sessions.sessions[0] must be an object",
        ),
        ("cache", lambda record: record["changes"][0]["rows"][0].update(joern=[]), "changes[0].rows[0].joern must be an object"),
        ("line-bool", lambda record: record["changes"][0]["rows"][0].update(line=True), "changes[0].rows[0].line must be an integer"),
        (
            "line-fraction",
            lambda record: record["changes"][0]["rows"][0].update(line=3.5),
            "changes[0].rows[0].line must be an integer",
        ),
        (
            "ok-int",
            lambda record: record["changes"][0]["rows"][0]["joern"].update(ok=1),
            "changes[0].rows[0].joern.ok must be a boolean",
        ),
        (
            "cache-key-object",
            lambda record: record["changes"][0]["rows"][0]["joern"].update(cache_key={"payload": "DO_NOT_ECHO"}),
            "changes[0].rows[0].joern.cache_key must be a string or null",
        ),
        (
            "summary-digest-object",
            lambda record: record["summary"].update(annotation_digest={"payload": "DO_NOT_ECHO"}),
            "summary.annotation_digest must be a string",
        ),
        (
            "book-digest-object",
            lambda record: record["book"].update(digest={"payload": "DO_NOT_ECHO"}),
            "book.digest must be a string",
        ),
        (
            "engine-digest-object",
            lambda record: record["image"].update(stamp_digest={"payload": "DO_NOT_ECHO"}),
            "image.stamp_digest must be a string",
        ),
        (
            "code-digest-object",
            lambda record: record["image"].update(code_digest={"payload": "DO_NOT_ECHO"}),
            "image.code_digest must be a string",
        ),
        (
            "change-digest-object",
            lambda record: record["changes"][0].update(annotation_digest={"payload": "DO_NOT_ECHO"}),
            "changes[0].annotation_digest must be a string",
        ),
        (
            "row-digest-object",
            lambda record: record["changes"][0]["rows"][0]["trace"].update(annotation_digest={"payload": "DO_NOT_ECHO"}),
            "changes[0].rows[0].trace.annotation_digest must be a string",
        ),
        (
            "joern-digest-object",
            lambda record: record["changes"][0]["rows"][0]["joern"].update(annotation_digest={"payload": "DO_NOT_ECHO"}),
            "changes[0].rows[0].joern.annotation_digest must be a string",
        ),
        (
            "reason-object",
            lambda record: record["changes"][0]["rows"][0]["joern"].update(reason={"payload": "DO_NOT_ECHO"}),
            "changes[0].rows[0].joern.reason must be a string or null",
        ),
        (
            "statement-object",
            lambda record: record["changes"][0]["rows"][0]["joern"].update(statement={"payload": "DO_NOT_ECHO"}),
            "changes[0].rows[0].joern.statement must be a string or null",
        ),
        (
            "process-total-object",
            lambda record: record["engine_processes"].update(total={"payload": "DO_NOT_ECHO"}),
            "engine_processes.total must be an integer",
        ),
        (
            "session-started-bool",
            lambda record: record["summary"]["engine_sessions"].update(started=True),
            "summary.engine_sessions.started must be an integer",
        ),
        (
            "session-cause-object",
            lambda record: record["summary"]["engine_sessions"].update(sessions=[_summary_session(cause={"payload": "DO_NOT_ECHO"})]),
            "summary.engine_sessions.sessions[0].cause must be a string",
        ),
        (
            "session-language-object",
            lambda record: record["summary"]["engine_sessions"].update(
                sessions=[_summary_session(build_language={"payload": "DO_NOT_ECHO"})]
            ),
            "summary.engine_sessions.sessions[0].build_language must be a string",
        ),
        (
            "session-case-object",
            lambda record: record["summary"]["engine_sessions"].update(sessions=[_summary_session(case_id={"payload": "DO_NOT_ECHO"})]),
            "summary.engine_sessions.sessions[0].case_id must be a string",
        ),
        (
            "cause-count-bool",
            lambda record: record["summary"]["engine_sessions"].update(by_cause={"answered": True}),
            "summary.engine_sessions.by_cause values must be non-negative integers",
        ),
        (
            "fallback-cause-count-bool",
            lambda record: (
                record["summary"].pop("engine_sessions"),
                record["changes"][0].update(sessions=[{"build_language": "python", "started": True, "causes": {"answered": True}}]),
            ),
            "changes[0].sessions[0].causes values must be non-negative integers",
        ),
        (
            "path-object",
            lambda record: record["changes"][0]["rows"][0].update(path={"payload": "DO_NOT_ECHO"}),
            "changes[0].rows[0].path must be a string",
        ),
        (
            "case-object",
            lambda record: record["changes"][0].update(case_id={"payload": "DO_NOT_ECHO"}),
            "changes[0].case_id must be a string",
        ),
        (
            "missing-producer",
            lambda record: record["changes"][0]["rows"][0].pop("trace"),
            "changes[0].rows[0] holds no trace",
        ),
    ],
)
def test_nested_record_shapes_consumed_by_the_comparator_are_refused(tmp_path, capsys, part, edit, said):
    first = copy.deepcopy(_minimal_comparable_record())
    edit(first)
    one = _write_record(tmp_path / f"{part}.json", first)
    two = _write_record(tmp_path / "valid.json", _minimal_comparable_record())

    assert e0_compare.main([str(one), str(two)]) == e0_compare.CANNOT_COMPARE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"E0 compare: cannot read an E0 record at {one}: {said}\n"
    assert "DO_NOT_ECHO" not in captured.err


def test_a_null_optional_fix_check_retains_the_absent_check_compatibility(tmp_path, capsys):
    first, second = (_minimal_comparable_record() for _ in range(2))
    first["changes"][0]["fix_check"] = None
    second["changes"][0]["fix_check"] = None
    one = _write_record(tmp_path / "one.json", first)
    two = _write_record(tmp_path / "two.json", second)

    assert e0_compare.main([str(one), str(two)]) == e0_compare.HOLDS
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "verdict: run 2 gives the annotations of run 1 byte for byte" in captured.out


def test_an_unmeasurable_fix_check_retains_its_null_digest_and_no_rows(tmp_path, capsys):
    first, second = (_minimal_comparable_record() for _ in range(2))
    unavailable = {"annotation_digest": None, "rows": [], "sessions": []}
    first["changes"][0]["fix_check"] = copy.deepcopy(unavailable)
    second["changes"][0]["fix_check"] = copy.deepcopy(unavailable)
    one = _write_record(tmp_path / "one.json", first)
    two = _write_record(tmp_path / "two.json", second)

    assert e0_compare.main([str(one), str(two)]) == e0_compare.HOLDS
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "case (fixing revision): annotation digest equal" in captured.out


@pytest.mark.parametrize(
    ("part", "edit", "expected"),
    [
        ("identical", lambda record: None, e0_compare.HOLDS),
        ("different", lambda record: record["summary"].update(annotation_digest="9" * 64), e0_compare.DOES_NOT_HOLD),
        ("missing-key", lambda record: record.pop("engine_processes"), e0_compare.CANNOT_COMPARE),
    ],
)
def test_minimal_records_retain_the_comparators_exit_semantics(tmp_path, capsys, part, edit, expected):
    first, second = (_minimal_comparable_record() for _ in range(2))
    edit(second)
    one = _write_record(tmp_path / "one.json", first)
    two = _write_record(tmp_path / f"{part}.json", second)

    assert e0_compare.main([str(one), str(two)]) == expected
    captured = capsys.readouterr()
    assert ("E0 compare:" in captured.err) is (expected == e0_compare.CANNOT_COMPARE)


def test_an_unexpected_runtime_fault_is_not_rewritten_as_an_input_refusal(tmp_path, monkeypatch, capsys):
    one = _write_record(tmp_path / "one.json", _minimal_comparable_record())
    two = _write_record(tmp_path / "two.json", _minimal_comparable_record())

    def crash(first, second):
        raise RuntimeError("unexpected comparator fault")

    monkeypatch.setattr(e0_compare, "compare", crash)
    with pytest.raises(RuntimeError, match="unexpected comparator fault"):
        e0_compare.main([str(one), str(two)])
    assert "E0 compare:" not in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["--help"]])
def test_the_comparison_is_a_command(argv, capsys):
    with pytest.raises(SystemExit) as stopped:
        e0_compare.main(argv)
    assert stopped.value.code == 0 and "RUN1" in capsys.readouterr().out


# ---- whether a covered path example's fixing revision still receives a flow (design.md, Amendment 19) ----


def _jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines()[1:]]


def test_each_covered_path_example_says_whether_its_fixing_revision_still_receives_a_flow(fixture_book, capsys):  # noqa: F811
    record, report, out = run_e0(fixture_book)
    cases = by_case(record)
    still, cut = cases["path-py"]["fix_check"], cases["path-ts-one"]["fix_check"]
    assert still["fix_still_flows"] == "yes" and still["sinks"] == [SINK.format(path="path_one.py", line=6)]
    assert cut["fix_still_flows"] == "no" and cut["sinks"] == []
    assert cases["path-ts-two"]["fix_check"]["fix_still_flows"] == "no"
    # Asked at the book's fixing revision (its base), whose parent is the vulnerable head, about the labelled function.
    assert (still["revision"], still["parent"]) == (cases["path-py"]["base"], cases["path-py"]["head"])
    assert still["function_lines"] == [4, 6]
    (labelled,) = [row for row in still["rows"] if row["label"] == 1]
    assert (labelled["path"], labelled["joern"]["flows"], labelled["joern"]["state"]) == ("path_one.py", 1, "present")
    # Only a covered path example is checked.
    assert sorted(case for case, entry in cases.items() if "fix_check" in entry) == ["path-py", "path-ts-one", "path-ts-two"]
    found = record["summary"]["readiness"]["path"]
    assert (found["covered"], found["ready"]) == (3, False)
    assert found["fix_still_flows"] == {
        "covered": 3,
        "yes": 1,
        "no": 2,
        "not_measured": 0,
        "cases": {"path-py": "yes", "path-ts-one": "no", "path-ts-two": "no"},
    }
    # Its own digest and rows; the change's digest stays its head rows'.
    assert cases["path-py"]["annotation_digest"] == e0_change.annotation_digest(_jsonl(out / "rows" / "path-py.jsonl"))
    fix_rows = _jsonl(out / "fix-rows" / "path-py.jsonl")
    assert still["annotation_digest"] == e0_change.annotation_digest(fix_rows)
    assert [row["head"] for row in fix_rows] == [cases["path-py"]["base"]]  # the rows are the fixing revision's
    # The extra build is recorded in the sessions and times like any other.
    (session,) = still["sessions"]
    assert session["started"] and session["build_language"] == "python" and session["causes"] == {"answered": 1}
    assert still["times"]["wall_seconds"] >= still["times"]["checkout_seconds"] >= 0
    # The ordinary changes that received a flow, beside the path coverage.
    assert (record["summary"]["ordinary"]["with_flow"], record["summary"]["ordinary"]["with_flow_cases"]) == (1, ["ordinary-src/util.ts"])

    examples = {row["case"]: row["fix still flows"] for row in _table_rows(report, "## Vulnerable examples")}
    assert examples["path-py"] == "yes: " + SINK.format(path="path_one.py", line=6)
    assert (examples["path-ts-one"], examples["path-ts-three"], examples["ac-py-body"]) == ("no", "-", "-")
    assert e0_markdown.PATH_COVERAGE in report.split("## Readiness", 1)[1].split("\n## ", 1)[0]
    assert "Ordinary changes that received a flow (at least one Joern row with a flow): 1 of 2 (ordinary-src/util.ts)." in report
    assert "| path-py (fixing revision) | python | fresh success | 1 | 0 | yes |" in report
    printed = capsys.readouterr().out
    assert "path-py (fixing revision): fix still flows yes" in printed


def test_the_fixing_revision_check_changes_no_digest_of_the_change_or_the_run(fixture_book, monkeypatch):  # noqa: F811
    checked, _, _ = run_e0(fixture_book, "checked", store_name="one")
    monkeypatch.setattr(e0_fix, "applies", lambda entry: False)
    unchecked, _, _ = run_e0(fixture_book, "unchecked", store_name="two")
    assert not any("fix_check" in entry for entry in unchecked["changes"])
    assert checked["summary"]["annotation_digest"] == unchecked["summary"]["annotation_digest"]
    assert {case: entry["annotation_digest"] for case, entry in by_case(checked).items()} == {
        case: entry["annotation_digest"] for case, entry in by_case(unchecked).items()
    }


def test_a_fixing_revision_check_that_fails_reads_not_measured_and_changes_no_coverage_or_exit(fixture_book, monkeypatch):  # noqa: F811
    def raising(root, change, producers):
        raise RuntimeError("a walk that raised")

    monkeypatch.setattr(e0_fix, "compute_rows", raising)
    record, report, _ = run_e0(fixture_book)  # exit 0: a side reading never makes the run exit 3
    assert by_case(record)["path-py"]["fix_check"]["fix_still_flows"] == "not measured: RuntimeError: a walk that raised"
    found = record["summary"]["readiness"]["path"]
    assert (found["covered"], found["ready"], found["not_measured"]) == (3, False, 0)
    assert (found["fix_still_flows"]["yes"], found["fix_still_flows"]["not_measured"]) == (0, 3)
    assert "| path | 3 of 5 | not ready | - | 3 of 5 | 1 | 0 of 3 (3 not measured) |" in report


def _fixture_clone(tmp_path, vulnerable, fixed):
    clone = tmp_path / "clone"
    clone.mkdir(parents=True)
    for args in (("init", "-q"), ("config", "user.name", "F"), ("config", "user.email", "f@example.invalid")):
        _git(clone, *args)
    head = _commit(clone, "app.py", vulnerable, "vulnerable")
    return clone, head, _commit(clone, "app.py", fixed, "fix")


def _path_change(head, base):
    return {"kind": "vulnerability", "case_id": "c", "repo": "o/r", "family": "path", "language": "python", "base": base, "head": head}


def test_the_fixing_revision_change_is_the_books_fix_asked_about_the_labelled_function_there(tmp_path):
    vulnerable = "import os\n\n\ndef handler(request):\n    return open(request.args['n'])\n"
    fixed_text = "import os\nimport safe\n\n\ndef handler(request):\n    return safe.open(request.args['n'])\n"
    clone, head, base = _fixture_clone(tmp_path, vulnerable, fixed_text)
    change = {**_path_change(head, base), "path": "app.py", "function": "handler", "function_lines": [4, 5]}
    fixed = e0_fix.fix_change(clone, change)
    # The push replays the fix forwards: from the vulnerable head (the fix's parent) to the fixing revision.
    assert (fixed["base"], fixed["head"]) == (head, base)
    assert (fixed["path"], fixed["function"], fixed["function_lines"]) == ("app.py", "handler", [5, 6])
    assert fixed["files"] == [{"path": "app.py", "head_lines": [[5, 6]]}]
    renamed = _fixture_clone(tmp_path / "renamed", vulnerable, vulnerable.replace("def handler", "def safe_handler"))
    with pytest.raises(e0_fix.NotPlaced, match="the labelled function handler is not placed at the fixing revision"):
        e0_fix.fix_change(renamed[0], {**change, "head": renamed[1], "base": renamed[2]})
    with pytest.raises(e0_fix.NotPlaced, match="no fixing revision"):
        e0_fix.fix_change(clone, {**change, "base": ""})


def _fix_row(**columns):
    return {"path": "app.py", "line": 4, "label": 1, "provenance.joern.ok": True, "provenance.joern.bytes_read": 9, **columns}


def test_the_fixing_revision_reading_is_yes_no_or_not_measured():
    flow = "source request kind request\nsink open(p) file app.py line 5 method handler\nsanitized no"
    assert e0_fix.decision([_fix_row(**{"feature.joern.flows": [flow], "feature.joern.dominance": []})]) == (
        "yes",
        ["sink open(p) file app.py line 5 method handler"],
    )
    empty = _fix_row(**{"feature.joern.flows": JOERN_CAUSES[0], "feature.joern.dominance": []})
    assert e0_fix.decision([empty]) == ("no", [])
    dominance_only = _fix_row(**{"feature.joern.flows": JOERN_CAUSES[0], "feature.joern.dominance": ["operation x file app.py line 5"]})
    assert e0_fix.decision([dominance_only]) == ("no", [])
    failed = _fix_row(
        **{"feature.joern.flows": "engine out of memory", "feature.joern.dominance": "engine out of memory"},
        **{"provenance.joern.ok": False, "provenance.joern.reason": "engine_out_of_memory: heap"},
    )
    assert e0_fix.decision([empty, failed]) == ("not measured: joern failed: engine out of memory: engine_out_of_memory", [])
    assert e0_fix.decision([{**empty, "label": None}]) == ("not measured: no row of the fixing revision is the labelled function", [])

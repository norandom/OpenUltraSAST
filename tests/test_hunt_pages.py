"""One page per example (task 3.2, Requirements 3.1 to 3.4; design.md "Pages").

A page is a pure function of stored records: the book example, the table rows of its change, the run record, the
answers and the vote. No engine, no model, no clock. The pages are compared byte for byte with the goldens under
`tests/golden/hunt_pages/`; a golden is the format, so a change of format is a change of a golden, read by a person.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

pytest.importorskip("dspy")

from openultrasast.hunt import pages  # noqa: E402
from openultrasast.hunt import program as hp  # noqa: E402
from openultrasast.hunt.pages import Answer, ExampleRun, VotedLocation  # noqa: E402

GOLDEN = Path(__file__).parent / "golden" / "hunt_pages"
DIGEST = "fixture-book-digest"

LABEL = {
    "case_id": "fixture-path-1",
    "repo": "fixture/app",
    "kind": "vulnerability",
    "base": "a" * 40,
    "head": "b" * 40,
    "family": "path",
    "path": "app.py",
    "function": "download",
    "function_lines": [4, 9],
    "files": [{"path": "app.py", "head_lines": [[4, 9]]}],
    "label_source": "GHSA-fixture",
    "language": "python",
}
ORDINARY = {
    "case_id": "fixture-ordinary-1",
    "repo": "fixture/app",
    "kind": "ordinary",
    "base": "c" * 40,
    "head": "d" * 40,
    "files": [{"path": "app.py", "head_lines": [[10, 15]]}],
}

FLOW = (
    'source request.args.get("name") kind framework\n'
    "step 1 app.py:download:5\n"
    "sink open(full) file app.py line 8 method download\n"
    "sanitizers none\n"
    "sanitized no"
)
TRACE = (
    "entry route boundary http access public\nparameter name\noperation file_read open line 8\nrequires none\ndominating none\nmissing none"
)
HELPER = ("app.py", 11, "helper", [10, 15])
# A raw reason of the kind the joern producer records for an unreadable checkout: it can name a host path.
UNREADABLE = "source_unreadable: OSError: [Errno 13] Permission denied: '/home/someone/clones/app/app.py'"


def _joern_ok(flows=(FLOW,), dominance=()):
    return {
        "feature.joern.flows": list(flows) if flows else "no source-to-sink path",
        "feature.joern.dominance": list(dominance),
        "provenance.joern.ok": True,
        "provenance.joern.reason": None,
        "provenance.joern.version": "3",
        "provenance.joern.bytes_read": 2048,
        "provenance.joern.image_digest": "sha256:fixture-image",
        "provenance.joern.joern_version": "4.0.1",
        "provenance.joern.exit_status": 0,
        "provenance.joern.startup_seconds": 12.5,
        "provenance.joern.query_seconds": 1.25,
        "provenance.joern.cache": "hit",
        "provenance.joern.cache_key": "fixture-key",
    }


def _joern_failed(statement, reason):
    return {
        "feature.joern.flows": statement,
        "feature.joern.dominance": statement,
        "provenance.joern.ok": False,
        "provenance.joern.reason": reason,
        "provenance.joern.version": "3",
        "provenance.joern.bytes_read": 0,
        "provenance.joern.image_digest": "sha256:fixture-image",
        "provenance.joern.joern_version": "4.0.1",
        "provenance.joern.exit_status": None,
        "provenance.joern.startup_seconds": 0.0,
        "provenance.joern.query_seconds": 0.0,
        "provenance.joern.cache": "unreadable",
        "provenance.joern.cache_key": None,
    }


def _trace(value):
    return {
        "feature.trace.trace": value,
        "provenance.trace.ok": True,
        "provenance.trace.reason": None,
        "provenance.trace.version": "1",
        "provenance.trace.bytes_read": 2048,
        "provenance.trace.runtime_seconds": 0.25,
    }


def _row(path, line, function, span, *producers):
    row = {"path": path, "line": line, "feature.source.function": function, "feature.source.span": span}
    for columns in producers:
        row.update(columns)
    return row


def _download(joern=None, trace=None):
    return _row("app.py", 5, "download", [4, 9], joern or _joern_ok(), trace or _trace([TRACE]))


def _record(change, mask, status="hunt_covered", failure=None):
    present = sorted(hp.signature_for(mask).input_fields)
    return {
        "id": change["case_id"],
        "status": status,
        "mask": sorted(mask),
        "inputs_present": [] if failure else present,
        "usd": 0.0042,
        "instrument": {"failure": failure},
    }


def _finding(line, family, rationale="", path="app.py", confidence=0.8):
    return {"path": path, "line": line, "family": family, "confidence": confidence, "rationale": rationale}


def _answers(*findings_per_sample):
    return tuple(Answer(sample=index, findings=tuple(findings)) for index, findings in enumerate(findings_per_sample))


def _run(change=LABEL, rows=None, mask=("trace",), answers=None, vote=(), arm="C", **record):
    return ExampleRun(
        arm=arm,
        book_digest=DIGEST,
        change=change,
        rows=tuple(rows if rows is not None else (_download(),)),
        record=_record(change, mask, **record),
        answers=answers if answers is not None else _answers((), (), ()),
        vote=tuple(vote),
    )


AT_LABEL = _finding(6, "path", "The name reaches open unchecked.")
ELSEWHERE = _finding(40, "path", "Another open.")

# One run per golden page: the name of the golden, the run, and the outcome and cause the records decide.
CASES = {
    "hit": (
        _run(
            answers=_answers([AT_LABEL], [AT_LABEL], []),
            vote=[VotedLocation("app.py", 6, "path", agreeing=2, samples=3, counts=True)],
        ),
        "hit",
        None,
    ),
    "miss_no_annotation": (
        _run(
            rows=(_download(joern=_joern_failed("source could not be read", UNREADABLE)),),
            answers=_answers([_finding(6, "access_control")], [], [_finding(6, "access_control")]),
            vote=[VotedLocation("app.py", 6, "access_control", agreeing=2, samples=3, counts=True)],
        ),
        "miss",
        "no annotation",
    ),
    "miss_no_annotation_masked": (
        _run(
            mask=("joern", "trace"),
            arm="A",
            answers=_answers([ELSEWHERE], [ELSEWHERE], [ELSEWHERE]),
            vote=[VotedLocation("app.py", 40, "path", agreeing=3, samples=3, counts=True)],
        ),
        "miss",
        "no annotation",
    ),
    "miss_wrong_family": (
        _run(
            answers=_answers([_finding(7, "access_control")], [_finding(6, "access_control")], []),
            vote=[VotedLocation("app.py", 6, "access_control", agreeing=2, samples=3, counts=True)],
        ),
        "miss",
        "wrong family",
    ),
    "miss_wrong_location": (
        _run(
            answers=_answers([ELSEWHERE], [ELSEWHERE], [AT_LABEL]),
            vote=[
                VotedLocation("app.py", 6, "path", agreeing=1, samples=3, counts=False),
                VotedLocation("app.py", 40, "path", agreeing=2, samples=3, counts=True),
            ],
        ),
        "miss",
        "wrong location",
    ),
    "to_be_read_nothing_named": (_run(), "miss", "to be read"),
    "to_be_read_vote_did_not_carry": (
        _run(
            answers=_answers([AT_LABEL], [_finding(40, "access_control")], []),
            vote=[
                VotedLocation("app.py", 6, "path", agreeing=1, samples=3, counts=False),
                VotedLocation("app.py", 40, "access_control", agreeing=1, samples=3, counts=False),
            ],
        ),
        "miss",
        "to be read",
    ),
    "ordinary_suspicion": (
        _run(
            change=ORDINARY,
            rows=(_row(*HELPER, _joern_ok(flows=(), dominance=()), _trace("no entry recognised")),),
            answers=_answers([_finding(12, "access_control", "No check.")], [_finding(13, "access_control")], []),
            vote=[VotedLocation("app.py", 12, "access_control", agreeing=2, samples=3, counts=True)],
        ),
        "suspicion",
        None,
    ),
    "ordinary_no_suspicion": (
        _run(change=ORDINARY, rows=(_row(*HELPER, _joern_ok(flows=(), dominance=()), _trace("no entry recognised")),)),
        "no suspicion",
        None,
    ),
    "instrument_failure": (_run(status="instrument_failure", failure="head_mismatch", answers=()), "instrument failure", None),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_records_decide_the_outcome_and_the_cause(name):
    run, outcome, cause = CASES[name]
    verdict = pages.decide(run)
    assert (verdict.outcome, verdict.cause) == (outcome, cause)


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_page_matches_its_golden(name):
    run, _, _ = CASES[name]
    assert pages.render_page(run) == (GOLDEN / f"{name}.md").read_text(encoding="utf-8")


def test_the_decided_causes_are_checked_in_the_order_of_the_list():
    """A failed annotation and an answer of the wrong family at the label: "no annotation" is set, the other is kept."""
    verdict = pages.decide(CASES["miss_no_annotation"][0])
    assert (verdict.cause, verdict.also) == ("no annotation", ("wrong family",))
    masked = pages.decide(CASES["miss_no_annotation_masked"][0])
    assert (masked.cause, masked.also) == ("no annotation", ("wrong location",))


def test_a_cause_statement_in_place_of_a_trace_is_no_annotation():
    run = _run(rows=(_download(trace=_trace("no entry recognised")),), mask=("joern",), arm="B")
    assert (pages.decide(run).outcome, pages.decide(run).cause) == ("miss", "no annotation")


def test_no_path_with_a_dominance_answer_is_an_annotation_and_not_no_annotation():
    """design.md: "no source-to-sink path" is the result of a query that ran; the person reads such a miss."""
    run = _run(rows=(_download(joern=_joern_ok(flows=(), dominance=())),))
    assert pages.decide(run).cause == "to be read"


def test_a_labelled_function_without_a_row_is_no_annotation():
    run = _run(rows=(_row("app.py", 30, "helper", [28, 33], _joern_ok(), _trace([TRACE])),))
    assert pages.decide(run).cause == "no annotation"


def test_the_two_causes_that_need_a_person_are_counted_apart():
    verdicts = [pages.decide(run) for run, _, _ in CASES.values()]
    assert pages.tally(verdicts) == {
        "hit": 1,
        "miss: no annotation": 2,
        "miss: wrong family": 1,
        "miss: wrong location": 1,
        "miss: annotation wrong": 0,
        "miss: annotation right and not used": 0,
        "miss: to be read": 2,
        "ordinary: suspicion": 1,
        "ordinary: no suspicion": 1,
        "instrument failure": 1,
    }


def test_the_byte_count_is_of_the_text_the_hunter_received_in_this_arm():
    run = CASES["hit"][0]
    shown = hp.render_rows(run.change, run.rows, {}, mask=run.record["mask"])["engine_flows"]
    assert f"{len(shown.encode('utf-8'))} bytes shown to the hunter" in pages.render_page(run)


def test_a_raw_reason_shows_its_code_only_and_no_host_path():
    page = pages.render_page(CASES["miss_no_annotation"][0])
    assert "source_unreadable" in page
    assert "/home/" not in page
    assert "Permission denied" not in page


def test_the_page_does_not_depend_on_the_order_of_the_stored_rows():
    rows = [_download(), _row("app.py", 30, "helper", [28, 33], _joern_ok(flows=()), _trace("no entry recognised"))]
    first = pages.render_page(_run(rows=rows))
    shuffled = list(rows)
    random.Random(7).shuffle(shuffled)
    assert pages.render_page(_run(rows=list(reversed(rows)))) == first
    assert pages.render_page(_run(rows=shuffled)) == first


def test_a_page_refuses_a_record_whose_inputs_are_not_those_of_its_mask():
    """The inputs the run record says the hunter received must be the inputs the mask renders, or the page would
    describe another arm than the one that ran."""
    run = CASES["hit"][0]
    other_arm = ExampleRun(**{**run.__dict__, "record": {**run.record, "inputs_present": _record(LABEL, ("joern",))["inputs_present"]}})
    with pytest.raises(ValueError, match="inputs"):
        pages.render_page(other_arm)

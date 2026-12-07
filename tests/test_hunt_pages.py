"""One page per example (tasks 3.2 and 3.4, Requirements 3.1 to 3.4, 4.7, 6.3; design.md "Pages", Amendment 15).

A page is a pure function of stored records: the book example, the table rows of its change, the run record, the
answers `sampling.ask` returned (filled in by `pages.page_inputs`, with `sampling.vote` over them) and the state of
the labelled function's annotation per producer. No engine, no model, no clock. The pages are compared byte for byte
with the goldens under `tests/golden/hunt_pages/`; a golden is the format, so a change of format is a change of a
golden, read by a person. Every test here runs with sockets blocked (`no_network`).
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

dspy = pytest.importorskip("dspy")

from hunt_sampling_fixtures import ScriptedEngine, no_network  # noqa: E402, F401  (no_network: an autouse fixture)

from openultrasast.hunt import pages, sampling  # noqa: E402
from openultrasast.hunt import program as hp  # noqa: E402
from openultrasast.hunt.pages import ExampleRun  # noqa: E402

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


def _asked(*per_sample):
    """Answers in the shape `sampling.ask` returns them: per sample a list of findings, or the failure code of a failed
    sample (a failed answer names nothing, as `sampling._failed` makes it)."""
    asked = []
    for sample, said in enumerate(per_sample):
        failure = said if isinstance(said, str) else None
        findings = [] if failure else list(said)
        asked.append({"sample": sample, "findings": findings, "failed": failure is not None, "failure": failure})
    return asked


def _states(mask, trace="present", joern="present"):
    """The state of the labelled function's annotation per producer, as the caller hands it in (task 4.1 decides it)."""
    return {"trace": "masked" if "trace" in mask else trace, "joern": "masked" if "joern" in mask else joern}


def _run(change=LABEL, rows=None, mask=("trace",), said=((), (), ()), arm="C", annotation=None, **record):
    inputs = pages.page_inputs(_asked(*said))
    if annotation is None:
        annotation = _states(mask) if change["kind"] == "vulnerability" else {}
    return ExampleRun(
        arm=arm,
        book_digest=DIGEST,
        change=change,
        rows=tuple(rows if rows is not None else (_download(),)),
        record=_record(change, mask, **record),
        answers=inputs.answers,
        vote=inputs.vote,
        annotation=annotation,
    )


AT_LABEL = _finding(6, "path", "The name reaches open unchecked.")
ELSEWHERE = _finding(40, "path", "Another open.")
EMPTY_JOERN = _joern_ok(flows=(), dominance=())  # "no source-to-sink path" beside an empty dominance list

# One run per golden page: the run, and the outcome, the answer-side cause and the annotation state it reads.
CASES = {
    "hit": (_run(said=([AT_LABEL], [AT_LABEL], [])), "hit", None, "present"),
    "miss_wrong_family": (
        _run(
            rows=(_download(joern=_joern_failed("source could not be read", UNREADABLE)),),
            said=([_finding(6, "access_control")], "APIConnectionError", [_finding(7, "access_control")]),
            annotation=_states(("trace",), joern="failed"),
        ),
        "miss",
        "wrong family",
        "failed",
    ),
    "miss_wrong_location": (
        _run(mask=("joern", "trace"), arm="A", said=([ELSEWHERE], [ELSEWHERE], [ELSEWHERE, AT_LABEL])),
        "miss",
        "wrong location",
        "masked",
    ),
    "miss_nothing_named": (
        _run(rows=(_download(joern=EMPTY_JOERN),), said=("unparseable", [], []), annotation=_states(("trace",), joern="empty")),
        "miss",
        "nothing named",
        "empty",
    ),
    "miss_to_be_read": (_run(said=([AT_LABEL], [_finding(40, "access_control")], [])), "miss", "to be read", "present"),
    "ordinary_suspicion": (
        _run(
            change=ORDINARY,
            rows=(_row(*HELPER, _joern_ok(flows=(), dominance=()), _trace("no entry recognised")),),
            said=([_finding(12, "access_control", "No check.")], [_finding(13, "access_control")], []),
        ),
        "suspicion",
        None,
        None,
    ),
    "ordinary_no_suspicion": (
        _run(change=ORDINARY, rows=(_row(*HELPER, _joern_ok(flows=(), dominance=()), _trace("no entry recognised")),)),
        "no suspicion",
        None,
        None,
    ),
    "instrument_failure": (_run(status="instrument_failure", failure="head_mismatch", said=()), "instrument failure", None, None),
    "instrument_failure_failed_answers": (
        _run(said=("RateLimitError", "unparseable", [AT_LABEL])),
        "instrument failure",
        None,
        None,
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_records_decide_the_outcome_the_answer_side_cause_and_the_annotation_state(name):
    run, outcome, cause, annotation = CASES[name]
    verdict = pages.decide(run)
    assert (verdict.outcome, verdict.cause, verdict.annotation) == (outcome, cause, annotation)


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_page_matches_its_golden(name):
    run = CASES[name][0]
    assert pages.render_page(run) == (GOLDEN / f"{name}.md").read_text(encoding="utf-8")


def test_the_goldens_show_every_annotation_state_and_every_answer_side_cause():
    misses = [(cause, annotation) for _, outcome, cause, annotation in CASES.values() if outcome == "miss"]
    assert {annotation for _, annotation in misses} == set(pages.ANNOTATION_STATES)
    assert {cause for cause, _ in misses} == {*pages.ANSWER_CAUSES, pages.TO_BE_READ}


# ---- the hit rule (Amendment 15): two of three answers each hit the label by the metric's rule -------------------

LABEL_AT_15 = {"case_id": "at-15", "kind": "vulnerability", "family": "path", "path": "app.py", "function": "f",
               "files": [{"path": "app.py", "head_lines": [[15, 15]]}]}  # fmt: skip


def _at(*lines, family="path"):
    return [_finding(line, family) for line in lines]


# name -> (answers, found by the hit rule, the lines the vote counts): the cases where agreement and the label disagree.
HIT_RULE = {
    "around-the-label-and-apart": ((_at(6), _at(24), []), True, []),
    "agree-away-from-the-label": ((_at(40), _at(42), []), False, [40, 42]),
    "chain-through-the-label": ((_at(5), _at(15), _at(25)), True, [5, 15, 25]),
    "chain-beside-the-label": ((_at(26), _at(36), _at(46)), False, [26, 36, 46]),
    "agree-at-the-label-in-another-family": ((_at(15, family="access_control"), _at(16, family="access_control"), []), False, [15, 16]),
    "one-answer-names-the-label-twice": ((_at(14, 16), [], []), False, []),
    "two-hits-beside-a-failed-answer": ((_at(15), "RateLimitError", _at(20)), True, [15, 20]),
    "eleven-lines-off-is-not-a-hit": ((_at(4), _at(26), _at(4)), False, [4]),
}


@pytest.mark.parametrize("name", HIT_RULE)
def test_the_hit_rule_and_the_vote_where_they_disagree(name):
    said, found, counted = HIT_RULE[name]
    asked = _asked(*said)
    assert sampling.found(LABEL_AT_15, asked) is found
    assert [location.line for location in sampling.vote(asked).counted] == counted
    run = _run(change=LABEL_AT_15, rows=(), mask=("joern", "trace"), arm="A", said=said)
    assert (pages.decide(run).outcome == "hit") is found


def test_an_answer_hits_by_the_metrics_rule_including_the_labelled_function():
    """The metric's location rule holds a finding inside the labelled function's lines as at the label."""
    asked = _asked(_at(9), _at(4), [])
    assert sampling.hits(LABEL, asked) == (0, 1) and sampling.found(LABEL, asked)


# ---- the two columns of a miss ---------------------------------------------------------------------------------


def test_the_answer_side_causes_are_checked_in_the_order_of_the_list():
    """Two answers name the labelled location in another family and the label's family elsewhere: both hold."""
    both = [_finding(6, "access_control"), _finding(40, "path")]
    verdict = pages.decide(_run(said=(both, both, [])))
    assert (verdict.cause, verdict.also) == ("wrong family", ("wrong location",))


@pytest.mark.parametrize("state", ["empty", "failed", "masked"])
def test_a_miss_without_a_present_annotation_is_not_to_be_read_when_its_answers_decide(state):
    """Amendment 15: an empty annotation is its own state, so a miss on it is never "to be read" for lack of a
    cause; the answers that name nothing read "nothing named" whatever the annotation's state."""
    mask = ("joern", "trace") if state == "masked" else ("trace",)
    rows = (_download(joern=EMPTY_JOERN),)
    verdict = pages.decide(_run(rows=rows, mask=mask, annotation=_states(mask, joern=state)))
    assert (verdict.outcome, verdict.cause, verdict.annotation) == ("miss", "nothing named", state)


def test_answers_that_decide_nothing_are_read_by_a_person_and_only_a_present_annotation_asks_about_the_annotation():
    said = ([AT_LABEL], [_finding(40, "access_control")], [])
    present = pages.decide(_run(said=said))
    empty = pages.decide(_run(rows=(_download(joern=EMPTY_JOERN),), said=said, annotation=_states(("trace",), joern="empty")))
    assert (present.cause, empty.cause) == ("to be read", "to be read")
    assert "annotation wrong" in present.why and "annotation wrong" not in empty.why


def test_the_annotation_state_is_taken_as_given_and_never_decided_by_the_page():
    """The page has no rule of its own for the state: the same rows read as the state they are handed."""
    rows = (_download(joern=EMPTY_JOERN),)
    for state in ("present", "empty", "failed"):
        assert pages.decide(_run(rows=rows, annotation=_states(("trace",), joern=state))).annotation == state


@pytest.mark.parametrize(
    "trace, joern, overall",
    [("present", "failed", "present"), ("empty", "failed", "failed"), ("empty", "empty", "empty"), ("failed", "present", "present")],
)
def test_an_arm_that_shows_both_annotations_reads_one_state_and_never_hides_a_failure_behind_an_empty_answer(trace, joern, overall):
    run = _run(mask=(), arm="full", annotation={"trace": trace, "joern": joern})
    assert pages.decide(run).annotation == overall


@pytest.mark.parametrize(
    "annotation, match",
    [
        ({"trace": "masked", "joern": "masked"}, "joern"),
        ({"trace": "present", "joern": "present"}, "trace"),
        ({"trace": "masked"}, "joern"),
        ({"trace": "masked", "joern": "covered"}, "covered"),
    ],
    ids=["shown-input-read-as-masked", "masked-input-read-as-present", "state-missing", "not-a-state"],
)
def test_a_page_refuses_an_annotation_state_that_is_not_of_its_arm(annotation, match):
    with pytest.raises(ValueError, match=match):
        pages.decide(_run(annotation=annotation))


def test_the_tally_keeps_both_columns():
    verdicts = [pages.decide(case[0]) for case in CASES.values()]
    assert pages.tally(verdicts) == {
        "examples": 9,
        "hit": 1,
        "miss: wrong family": 1,
        "miss: wrong location": 1,
        "miss: nothing named": 1,
        "miss: annotation wrong": 0,
        "miss: annotation right and not used": 0,
        "miss: to be read": 1,
        "miss, annotation present": 1,
        "miss, annotation empty": 1,
        "miss, annotation failed": 1,
        "miss, annotation masked": 1,
        "ordinary: suspicion": 1,
        "ordinary: no suspicion": 1,
        "instrument failure": 2,
    }


# ---- failed answers --------------------------------------------------------------------------------------------


def test_a_failed_answer_is_shown_failed_with_its_code_and_never_as_no_findings():
    page = pages.render_page(CASES["miss_wrong_family"][0])
    answer = page.split("### Answer 2, sample 1\n\n", 1)[1].split("###", 1)[0]
    assert "failed: APIConnectionError" in answer and "no findings" not in answer
    unparseable = pages.render_page(CASES["miss_nothing_named"][0]).split("### Answer 1, sample 0\n\n", 1)[1].split("###", 1)[0]
    assert "failed: unparseable" in unparseable and "no findings" not in unparseable


@pytest.mark.parametrize("change", [LABEL, ORDINARY], ids=["vulnerable", "ordinary"])
def test_two_failed_answers_of_three_are_an_instrument_failure_shown_and_not_scored(change):
    rows = (_download(),) if change is LABEL else (_row(*HELPER, _joern_ok(), _trace([TRACE])),)
    run = _run(change=change, rows=rows, said=("RateLimitError", [_finding(12, "path")], "unparseable"))
    verdict = pages.decide(run)
    assert (verdict.outcome, verdict.cause, verdict.annotation) == ("instrument failure", None, None)
    assert "2 of 3 answers failed" in verdict.why
    counts = pages.tally([verdict])
    assert counts["instrument failure"] == 1 and counts["examples"] == 1
    assert sum(value for key, value in counts.items() if key not in ("instrument failure", "examples")) == 0
    page = pages.render_page(run)
    assert "failed: RateLimitError" in page and "app.py:12" in page  # shown: the answers and the vote stay on the page


def test_one_failed_answer_of_three_is_scored():
    verdict = pages.decide(_run(said=([AT_LABEL], "RateLimitError", [AT_LABEL])))
    assert verdict.outcome == "hit" and verdict.hits == (0, 2)


# ---- the vote on the page --------------------------------------------------------------------------------------


def test_a_voted_location_shows_every_family_its_answers_named():
    run = _run(said=([_finding(6, "path")], [_finding(7, "access_control")], []))
    (first, second) = run.vote
    assert (first.line, first.families, first.agreeing, first.counts) == (6, (("access_control", 1), ("path", 1)), 2, True)
    assert "- app.py:6: named by 2 of 3 answers, counts; families: access_control (1), path (1)" in pages.render_page(run)


def test_the_page_inputs_are_ask_and_vote_without_a_second_rule(tmp_path):
    """The page is filled from what `sampling.ask` returns, and its vote is `sampling.vote` over those answers."""
    program = hp.HuntProgram(mask=["trace"])
    inputs = hp.render_rows(LABEL, (_download(),), {}, mask=program.mask)
    script = [_chat(AT_LABEL), RuntimeError("provider said sk-secret"), _chat(_finding(8, "path"))]
    engine = ScriptedEngine(script)
    lm = dspy.LM("openai/deepseek-flash", engine=engine, cache=False, temperature=0.0, max_tokens=512, num_retries=0)
    with dspy.context(lm=lm, adapter=dspy.ChatAdapter(use_json_adapter_fallback=False)):
        asked = sampling.ask(program, inputs)
    filled = pages.page_inputs(asked)
    result = sampling.vote(asked)
    assert len(engine.requests) == 3
    code = asked[1].failure  # the type of the error DSPy raised for the provider's (it wraps it), as `ask` kept it
    assert code and "sk-secret" not in code
    assert [(answer.sample, answer.failed, answer.failure) for answer in filled.answers] == [
        (0, False, None),
        (1, True, code),
        (2, False, None),
    ]
    assert [(location.path, location.line, location.agreeing, location.counts, location.families) for location in filled.vote] == [
        (location.path, location.line, len(location.answers), location.counts, location.families) for location in result.locations
    ]
    run = ExampleRun("C", DIGEST, LABEL, (_download(),), _record(LABEL, ("trace",)), filled.answers, filled.vote, _states(("trace",)))
    verdict = pages.decide(run)
    assert verdict.outcome == "hit" and sampling.found(LABEL, asked) and verdict.hits == sampling.hits(LABEL, asked)
    assert f"failed: {code}" in pages.render_page(run) and "sk-secret" not in pages.render_page(run)


def _chat(*findings):
    return f"[[ ## findings ## ]]\n{json.dumps(list(findings))}\n\n[[ ## completed ## ]]"


# ---- unchanged from task 3.2 -----------------------------------------------------------------------------------


def test_the_byte_count_is_of_the_text_the_hunter_received_in_this_arm():
    run = CASES["hit"][0]
    shown = hp.render_rows(run.change, run.rows, {}, mask=run.record["mask"])["engine_flows"]
    assert f"{len(shown.encode('utf-8'))} bytes shown to the hunter" in pages.render_page(run)


def test_a_raw_reason_shows_its_code_only_and_no_host_path():
    page = pages.render_page(CASES["miss_wrong_family"][0])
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


def test_an_annotation_text_with_backticks_keeps_its_fence():
    """A fence is longer than any run of backticks in the text it holds, so the text cannot close it."""
    flow = FLOW + "\nnote ```quoted``` and ````four````"
    page = pages.render_page(_run(rows=(_download(joern=_joern_ok(flows=(flow,))),)))
    assert "`````text\n" in page and "note ```quoted``` and ````four````" in page

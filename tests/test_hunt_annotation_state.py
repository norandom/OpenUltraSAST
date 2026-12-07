"""The state of an annotation of one function: present, empty, failed or masked (design.md, Amendment 15)."""

from __future__ import annotations

import pytest

from openultrasast.hunt import annotation_state as module
from openultrasast.hunt.annotation_state import EMPTY, FAILED, MASKED, PRESENT, STATES, annotation_state, labelled_state

FLOW = "source request.args.get(...) kind framework\nsink open(...) file app.py line 6 method download\nsanitizers none\nsanitized no"
DOMINANCE = "operation db.execute(...) file app.py line 6 method download\nguard dominates no"
TRACE = "entry route boundary http access public\noperation write fact line 7\nrequires auth\ndominating none\nmissing auth"


def joern(flows, dominance, *, ok=True, reason=None, bytes_read=120):
    return {
        "feature.joern.flows": flows,
        "feature.joern.dominance": dominance,
        "provenance.joern.ok": ok,
        "provenance.joern.reason": reason,
        "provenance.joern.bytes_read": bytes_read,
    }


def trace(value, *, ok=True, reason=None, bytes_read=80):
    return {
        "feature.trace.trace": value,
        "provenance.trace.ok": ok,
        "provenance.trace.reason": reason,
        "provenance.trace.bytes_read": bytes_read,
    }


@pytest.mark.parametrize(
    ("row", "state", "statement", "reason"),
    [
        # An answer: a rendered flow, a rendered dominance answer, or both.
        (joern([FLOW], [DOMINANCE]), PRESENT, None, None),
        (joern([FLOW], []), PRESENT, None, None),
        (joern("no source-to-sink path", [DOMINANCE]), PRESENT, None, None),
        # The engine ran and found nothing: no path beside an empty dominance list.
        (joern("no source-to-sink path", []), EMPTY, "no source-to-sink path; dominance: none", None),
        # A failure: the closed-list statement stands in both columns, and the reason is kept.
        (
            joern("function not found in graph", "function not found in graph", ok=False, reason="dominance_function_unresolved"),
            FAILED,
            "function not found in graph",
            "dominance_function_unresolved",
        ),
        (
            joern("engine did not start", "engine did not start", ok=False, reason="engine_exit_1"),
            FAILED,
            "engine did not start",
            "engine_exit_1",
        ),
        (joern(None, None, ok=False, reason="ValueError"), FAILED, None, "ValueError"),
        # Requirement 2.5: zero bytes read is a failure whatever the columns hold.
        (joern([FLOW], [DOMINANCE], bytes_read=0), FAILED, "no source bytes read", None),
        (joern("no source-to-sink path", [], bytes_read=None), FAILED, "no source bytes read", None),
        # An ok row with a shape no result has is not taken as one.
        (joern([], []), FAILED, "the annotation has a shape no result has", None),
        (joern("engine timed out", []), FAILED, "engine timed out", None),
        (joern([FLOW], "x"), FAILED, "the annotation has a shape no result has", None),
        (joern([""], []), FAILED, "the annotation has a shape no result has", None),
        # Masked: the row holds none of the producer's columns.
        ({"provenance.joern.ok": True}, MASKED, None, None),
        ({}, MASKED, None, None),
        # A dominance column that holds no list is no answer, even beside a flow.
        ({**joern([FLOW], []), "feature.joern.dominance": None}, FAILED, "the annotation has a shape no result has", None),
    ],
)
def test_the_state_of_a_joern_annotation(row, state, statement, reason):
    found = annotation_state(row, "joern")
    assert (found.state, found.statement, found.reason) == (state, statement, reason)


def test_a_joern_annotation_missing_one_column_is_failed():
    row = joern([FLOW], [])
    del row["feature.joern.dominance"]
    found = annotation_state(row, "joern")
    assert found.state == FAILED
    assert found.statement == "a column of the annotation is missing"


@pytest.mark.parametrize(
    ("row", "state", "statement", "reason"),
    [
        (trace([TRACE]), PRESENT, None, None),
        (trace([TRACE, TRACE]), PRESENT, None, None),
        # A trace with no step: the prover ran and holds none.
        (trace([]), EMPTY, "no trace", None),
        (trace(["", "  "]), EMPTY, "no trace", None),
        # A cause statement in place of a trace: the prover's two fields do not say it ran and found nothing.
        (trace("to be read"), FAILED, "to be read", None),
        (trace("no entry recognised"), FAILED, "no entry recognised", None),
        (trace("language not supported"), FAILED, "language not supported", None),
        (trace(None, ok=False, reason="no_source_bytes", bytes_read=0), FAILED, None, "no_source_bytes"),
        (trace(None, ok=False, reason="head_mismatch"), FAILED, None, "head_mismatch"),
        (trace([TRACE], bytes_read=0), FAILED, "no source bytes read", None),
        (trace({"trace": TRACE}), FAILED, "the annotation has a shape no result has", None),
        ({"provenance.trace.ok": True}, MASKED, None, None),
    ],
)
def test_the_state_of_a_trace_annotation(row, state, statement, reason):
    found = annotation_state(row, "trace")
    assert (found.state, found.statement, found.reason) == (state, statement, reason)


def test_an_ok_flag_that_is_not_true_is_a_failure():
    """`ok` must be the boolean True: a string "true" or 1 read back from a hand-edited record is no ok."""
    for ok in ("true", 1, None):
        assert annotation_state(joern([FLOW], [], ok=ok), "joern").state == FAILED


def test_an_unknown_producer_is_refused():
    with pytest.raises(ValueError, match="no annotation state for producer"):
        annotation_state({}, "diff")


def test_the_states_are_the_four_of_the_amendment():
    assert STATES == ("present", "empty", "failed", "masked")
    assert module.PRODUCERS == ("trace", "joern")


def labelled(row, label=1):
    return {**row, "label": label}


@pytest.mark.parametrize(
    ("rows", "state"),
    [
        ([labelled(joern([FLOW], []))], PRESENT),
        # A present row of the labelled function covers it, whatever its other rows say.
        ([labelled(joern("no source-to-sink path", [])), labelled(joern([FLOW], []))], PRESENT),
        # A failure is never hidden behind an empty row of the same function.
        ([labelled(joern("no source-to-sink path", [])), labelled(joern(None, None, ok=False, reason="engine_timeout"))], FAILED),
        ([labelled(joern("no source-to-sink path", []))], EMPTY),
        ([labelled({})], MASKED),
        # Rows of other functions do not count.
        ([labelled(joern([FLOW], []), label=0), labelled(joern("no source-to-sink path", []))], EMPTY),
        ([labelled(joern([FLOW], []), label=None)], FAILED),
        ([], FAILED),
    ],
)
def test_the_state_of_the_labelled_function_over_its_rows(rows, state):
    assert labelled_state(rows, "joern").state == state


def test_no_labelled_row_says_so():
    found = labelled_state([labelled(joern([FLOW], []), label=0)], "joern")
    assert found.state == FAILED
    assert found.statement == "no row of this change is the labelled function"


@pytest.mark.parametrize(
    ("row", "producer", "family", "covered"),
    [
        # Access control: any present annotation covers, a trace, a dominance answer or a flow (Amendment 16).
        (trace([TRACE]), "trace", "access_control", True),
        (joern("no source-to-sink path", [DOMINANCE]), "joern", "access_control", True),
        (joern([FLOW], []), "joern", "access_control", True),
        (joern([FLOW], [DOMINANCE]), "joern", "access_control", True),
        # Path: only a source-to-sink flow covers. The producer keeps only the flows whose sink lies in the row's
        # function, so a flow in the row reaches it; a dominance answer without a flow is present and covers nothing.
        (joern([FLOW], []), "joern", "path", True),
        (joern([FLOW], [DOMINANCE]), "joern", "path", True),
        (joern("no source-to-sink path", [DOMINANCE]), "joern", "path", False),
        (trace([TRACE]), "trace", "path", False),
        # A state other than present covers nothing in either family.
        (joern("no source-to-sink path", []), "joern", "access_control", False),
        (joern("no source-to-sink path", []), "joern", "path", False),
        (joern([FLOW], [], ok=False, reason="engine_exit_1"), "joern", "path", False),
        (joern([FLOW], [DOMINANCE], bytes_read=0), "joern", "access_control", False),
        (joern("function not found in graph", "function not found in graph", ok=False), "joern", "path", False),
        (trace([]), "trace", "access_control", False),
        (trace("to be read"), "trace", "access_control", False),
        ({}, "joern", "path", False),
        ({}, "trace", "access_control", False),
    ],
)
def test_whether_an_annotation_covers_its_function_depends_on_the_family(row, producer, family, covered):
    assert module.covers(row, producer, family) is covered


def test_a_dominance_answer_without_a_flow_is_still_present_for_pages():
    """The coverage rule of the path family does not change the state a page reads (Amendment 16)."""
    row = joern("no source-to-sink path", [DOMINANCE])
    assert annotation_state(row, "joern").state == PRESENT
    assert not module.covers(row, "joern", "path")


def test_coverage_is_asked_for_a_family_of_the_book_only():
    from openultrasast.hunt.book import FAMILIES

    assert module.COVERAGE_FAMILIES == FAMILIES
    with pytest.raises(ValueError, match="no coverage rule for family"):
        module.covers(joern([FLOW], []), "joern", "sql")
    with pytest.raises(ValueError, match="no annotation state for producer"):
        module.covers({}, "diff", "path")


def test_the_state_of_the_labelled_function_keeps_the_deciding_row_cause():
    rows = [labelled(joern("engine timed out", "engine timed out", ok=False, reason="engine_timeout"))]
    found = labelled_state(rows, "joern")
    assert (found.state, found.statement, found.reason) == (FAILED, "engine timed out", "engine_timeout")

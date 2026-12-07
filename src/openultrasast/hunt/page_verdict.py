"""What a page decides: the page's inputs, hit or miss of one example in one arm, the two columns of a miss, the tally.

Design "Pages" and Amendment 15, Requirements 3.1 to 3.4, 4.7 and 6.3; split out of `pages.py` in task 3.4, which keeps
the rendering. Everything here is a function of stored records: no engine, no model, no clock.

The inputs. `page_inputs` is the one function that fills a page's answers and vote: from what `sampling.ask` returned
it takes each answer as `Answer` (its sample index, its findings, whether it failed and the failure's code), and the
vote is `sampling.vote` over the same answers, so a page never shows a vote of other answers. The state of the
labelled function's annotation is handed in per producer (`ExampleRun.annotation`): present, empty (the engine ran and
found nothing), failed or masked. The page has no rule that decides it (task 4.1 owns that rule); it checks only that
each state is of this arm, masked exactly when the arm does not show the producer's input, and reads one state over
the inputs shown in the order `annotation_state` reads the rows of one function: an answer covers it, a failure is
never hidden behind an empty answer, masked when the arm shows none (`_OVERALL`).

The outcome, in this order:

1. "instrument failure": the run recorded one, or a majority of the answers (two of three) failed. Not scored, counted
   apart, and counted toward the rule of Requirement 4.7 (`tally`'s "instrument failure" beside "examples").
2. An ordinary change: "suspicion" when the vote carries a location, "no suspicion" otherwise.
3. "hit" when the example is found by the hit rule of `sampling_vote` (`found`: a majority of the answers each hit
   the label by `metric.search_outcome`); the vote decides no hit.
4. Otherwise "miss", with two columns (Amendment 15): the annotation state, and the answer-side cause. The answer-side
   cause is read from the answers alone, the same way in every arm, so arm A ("masked") compares with the other arms.
   It is the first of these that a majority of the answers shows, the others that hold kept as "also holds":
   "wrong family" (they name the labelled location, by the metric's location rule), "wrong location" (they name the
   label's family), "nothing named" (they name no location). A failed answer shows none of them. When none holds the
   cause is "to be read" and a person sets it; on a present annotation the person sets "annotation wrong" or
   "annotation right and not used" (Requirement 3.2), which the records never decide. An empty annotation is its own
   state and is never read as "to be read" for lack of a cause (task 3.2 read an empty Joern row as an annotation, so
   its misses fell to "to be read"): on an annotation that is not present, "to be read" says only that the answers
   decide no answer-side cause, and the person sets one from the answers.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from .metric import _location_match
from .program import ANNOTATION_INPUTS, render_rows
from .sampling_vote import TOLERANCE, field_of, findings_of, found, hits, majority, names_location, vote

ANNOTATION_STATES = ("present", "empty", "failed", "masked")
# One state over the inputs an arm shows: the first of these that a producer reads (module docstring).
_OVERALL = ("present", "failed", "empty", "masked")
ANSWER_CAUSES = ("wrong family", "wrong location", "nothing named")
PERSON_CAUSES = ("annotation wrong", "annotation right and not used")
TO_BE_READ = "to be read"
INSTRUMENT_FAILURE = "instrument_failure"


@dataclass(frozen=True)
class Answer:
    """One answer of the program: its sample index, its findings, and for a failed answer the failure's code."""

    sample: int
    findings: tuple[Mapping[str, Any], ...] = ()
    failed: bool = False
    failure: str | None = None


@dataclass(frozen=True)
class VotedLocation:
    """One location the answers named, as `sampling.vote` returns it: every family its answers named there (with how
    many answers named it), how many of the answers name it, and whether it counts. The page does not vote again."""

    path: str
    line: int
    families: tuple[tuple[str, int], ...]
    agreeing: int
    samples: int
    counts: bool


@dataclass(frozen=True)
class ExampleRun:
    """The stored records of one example in one arm; `annotation` is the state per producer (module docstring)."""

    arm: str
    book_digest: str
    change: Mapping[str, Any]
    rows: Sequence[Mapping[str, Any]]
    record: Mapping[str, Any]
    answers: Sequence[Answer]
    vote: Sequence[VotedLocation]
    annotation: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Verdict:
    """The outcome; for a vulnerable example scored the annotation state and the samples that hit the label; for a
    miss the answer-side cause, why, and the other causes that hold."""

    outcome: str
    cause: str | None = None
    why: str = ""
    also: tuple[str, ...] = ()
    annotation: str | None = None
    hits: tuple[int, ...] = ()


class PageInputs(NamedTuple):
    answers: tuple[Answer, ...]
    vote: tuple[VotedLocation, ...]


def page_inputs(predictions: Sequence[Any], tolerance: int = TOLERANCE) -> PageInputs:
    """The answers and the vote of one example as a page takes them, from the answers `sampling.ask` returned (a
    `dspy.Prediction` or its stored mapping each); the vote is `sampling.vote` over the same answers."""
    answers = tuple(_answer(prediction) for prediction in predictions)
    result = vote(predictions, tolerance)
    voted = tuple(
        VotedLocation(location.path, location.line, location.families, len(location.answers), result.answers, location.counts)
        for location in result.locations
    )
    return PageInputs(answers, voted)


def _answer(prediction: Any) -> Answer:
    sample = field_of(prediction, "sample")
    if isinstance(sample, bool) or not isinstance(sample, int):
        raise ValueError("an answer without its sample index: a page shows each answer under the index `ask` gave it")
    failed = bool(field_of(prediction, "failed", False))
    failure = field_of(prediction, "failure") if failed else None
    return Answer(sample, tuple(findings_of(prediction)), failed, None if failure is None else str(failure))


def ordered_answers(answers: Iterable[Answer]) -> list[Answer]:
    return sorted(answers, key=lambda answer: answer.sample)


def answer_hits(change: Mapping[str, Any], answers: Sequence[Answer]) -> tuple[int, ...]:
    """The samples whose answer hits the label by the hit rule's own `hits`."""
    ordered = ordered_answers(answers)
    return tuple(ordered[position].sample for position in hits(change, ordered))


def reason_code(reason: object) -> str:
    """A recorded reason as a page shows it: the code before the first colon; the rest stays in the stored row."""
    if reason is None:
        return "none"
    text = str(reason)
    code = text.split(":", 1)[0].strip()
    return text if code == text else f"{code} (the rest of the reason is in the stored row)"


def samples_text(samples: Sequence[int]) -> str:
    if not samples:
        return "none"
    words = [str(sample) for sample in samples]
    listed = words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]
    return f"sample {listed}" if len(words) == 1 else f"samples {listed}"


# ---- the arm and the annotation state ----


def shown_inputs(run: ExampleRun) -> dict[str, str]:
    """The inputs the hunter received in this arm, rendered as the hunter received them; none when the run failed."""
    if run.record.get("status") == INSTRUMENT_FAILURE:
        return {}
    shown = render_rows(run.change, run.rows, {}, mask=run.record.get("mask") or ())
    if sorted(shown) != sorted(run.record.get("inputs_present") or ()):
        raise ValueError("the record's inputs are not the inputs its mask renders: these records are not of one run")
    return shown


def annotation_state(run: ExampleRun, shown: Mapping[str, str]) -> str:
    """The state of the labelled function's annotation over the inputs this arm shows (module docstring)."""
    for name, producer in ANNOTATION_INPUTS.items():
        state = run.annotation.get(producer)
        if state not in ANNOTATION_STATES:
            raise ValueError(f"the annotation state of producer {producer} is {state!r}, not one of {', '.join(ANNOTATION_STATES)}")
        if (state == "masked") == (name in shown):
            arm = "shows" if name in shown else "does not show"
            raise ValueError(f"the annotation of producer {producer} reads {state}, but this arm {arm} its input {name}")
    return min((run.annotation[producer] for producer in ANNOTATION_INPUTS.values()), key=_OVERALL.index)


# ---- deciding ----


def _answer_side(change: Mapping[str, Any], answers: Sequence[Answer]) -> dict[str, tuple[int, ...]]:
    """Per answer-side cause, the samples whose answer shows it: the labelled location named (any family), the label's
    family named (any location), no location named. A failed answer shows none."""
    shown: dict[str, list[int]] = {cause: [] for cause in ANSWER_CAUSES}
    for answer in ordered_answers(answers):
        if answer.failed:
            continue
        if any(_location_match(change, finding, TOLERANCE) for finding in answer.findings):
            shown["wrong family"].append(answer.sample)
        if any(finding.get("family") == change.get("family") for finding in answer.findings):
            shown["wrong location"].append(answer.sample)
        if not any(names_location(finding) for finding in answer.findings):
            shown["nothing named"].append(answer.sample)
    return {cause: tuple(samples) for cause, samples in shown.items()}


def _cause_why(cause: str, samples: Sequence[int], change: Mapping[str, Any], need: int, total: int) -> str:
    who = samples_text(samples)
    if cause == "wrong family":
        return (
            f"{who} name the labelled location, and fewer than {need} of {total} name it with the label's family ({change.get('family')})"
        )
    if cause == "wrong location":
        return f"{who} name the label's family ({change.get('family')}), and fewer than {need} of {total} name it at the labelled location"
    return f"{who} name no location"


def _to_be_read_why(side: Mapping[str, Sequence[int]], state: str, need: int, total: int) -> str:
    seen = (
        f"named the labelled location: {samples_text(side['wrong family'])}; named the label's family: "
        f"{samples_text(side['wrong location'])}; named no location: {samples_text(side['nothing named'])}"
    )
    head = f"no answer-side cause holds for {need} of {total} answers ({seen}); "
    if state == "present":
        return head + 'the records do not decide between "annotation wrong" and "annotation right and not used", so a person sets the cause'
    return head + f"the annotation is {state}, so a person reads the answers and sets the answer-side cause"


def _miss(change: Mapping[str, Any], answers: Sequence[Answer], state: str) -> Verdict:
    side = _answer_side(change, answers)
    need, total, hitting = majority(len(answers)), len(answers), answer_hits(change, answers)
    held = [cause for cause in ANSWER_CAUSES if len(side[cause]) >= need]
    if not held:
        return Verdict("miss", TO_BE_READ, _to_be_read_why(side, state, need, total), (), state, hitting)
    cause, *also = held
    return Verdict("miss", cause, _cause_why(cause, side[cause], change, need, total), tuple(also), state, hitting)


def _failed_answers(run: ExampleRun) -> Verdict | None:
    """Requirement 4.7: an instrument failure recorded by the run, or a majority of failed answers; None otherwise."""
    if run.record.get("status") == INSTRUMENT_FAILURE:
        failure = (run.record.get("instrument") or {}).get("failure")
        why = f"the run recorded {reason_code(failure)}; the example is not scored and is counted apart (Requirement 4.7)"
        return Verdict("instrument failure", why=why)
    failed = [answer for answer in ordered_answers(run.answers) if answer.failed]
    if len(failed) < majority(len(run.answers)):
        return None
    codes = ", ".join(f"sample {answer.sample}: {reason_code(answer.failure)}" for answer in failed)
    why = (
        f"{len(failed)} of {len(run.answers)} answers failed ({codes}); with a majority failed the example is not scored "
        "and is counted apart (Requirement 4.7)"
    )
    return Verdict("instrument failure", why=why)


def decide(run: ExampleRun) -> Verdict:
    """The outcome of one example in one arm and, for a miss, its annotation state and answer-side cause."""
    failure = _failed_answers(run)
    if failure is not None:
        return failure
    if run.change.get("kind") != "vulnerability":
        counted = [location for location in run.vote if location.counts]
        if not counted:
            return Verdict("no suspicion", why="the vote carries no location")
        plural = "location" if len(counted) == 1 else "locations"
        return Verdict("suspicion", why=f"the vote carries {len(counted)} {plural} on an ordinary change")
    state = annotation_state(run, shown_inputs(run))
    if found(run.change, ordered_answers(run.answers)):
        why = (
            f"a majority of the answers each hit the label by the metric's rule: a finding of the label's family within "
            f"{TOLERANCE} lines of the labelled location"
        )
        return Verdict("hit", why=why, annotation=state, hits=answer_hits(run.change, run.answers))
    return _miss(run.change, run.answers, state)


TALLY_KEYS = (
    "examples",
    "hit",
    *(f"miss: {cause}" for cause in (*ANSWER_CAUSES, *PERSON_CAUSES, TO_BE_READ)),
    *(f"miss, annotation {state}" for state in ANNOTATION_STATES),
    "ordinary: suspicion",
    "ordinary: no suspicion",
    "instrument failure",
)


def _tally_keys(verdict: Verdict) -> tuple[str, ...]:
    if verdict.outcome == "miss":
        return "examples", f"miss: {verdict.cause}", f"miss, annotation {verdict.annotation}"
    if verdict.outcome in ("suspicion", "no suspicion"):
        return "examples", f"ordinary: {verdict.outcome}"
    return "examples", verdict.outcome


def tally(verdicts: Iterable[Verdict]) -> dict[str, int]:
    """Counts by outcome, and for the misses both columns: the answer-side cause and the annotation state.

    "to be read" is its own count until a person sets the cause; the two causes a person sets are counted once a
    person has set them (a verdict whose cause is one of them). "instrument failure" beside "examples" is what the rule
    of Requirement 4.7 reads (more than one example in ten of an arm)."""
    counts = dict.fromkeys(TALLY_KEYS, 0)
    for verdict in verdicts:
        keys = _tally_keys(verdict)
        unknown = [key for key in keys if key not in counts]
        if unknown:
            raise ValueError(f"not an outcome, a cause or a state of the closed lists: {', '.join(unknown)}")
        for key in keys:
            counts[key] += 1
    return counts

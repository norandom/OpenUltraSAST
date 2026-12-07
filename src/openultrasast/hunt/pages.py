"""One page per example and arm: what the driver received, what it answered, hit or miss, and why it missed.

Design "Pages" and Amendment 15, Requirements 3.1 to 3.4. A page is a pure function of stored records: the book example
(the label), the table rows of its change (the annotations and their provenance), the run record (mask, inputs shown,
status, spend), the answers and the vote (`page_inputs`, from what `sampling.ask` returned) and the state of the
labelled function's annotation per producer. It starts no engine, calls no model, reads no clock and names no host
path, and it orders everything it lists, so a page is byte-stable. The format is Markdown that reads as plain text in a
terminal; where the file goes is task 3.3's.

What a page decides (outcome, the two columns of a miss, the tally) is `page_verdict`, re-exported here; this module
renders. The annotation text on a page is what `program.render_rows` gave the hunter, never a second rendering of it;
its byte count is that of the whole input the hunter received in this arm. A record whose inputs are not the ones its
mask renders over the rows is refused, so a page never describes one arm with another arm's records.

A raw reason can carry a host path (`source_unreadable: OSError: ... '/home/...'`), and pages are published under
`benchmarks/measurements/` (Requirement 6.8). So a page shows a reason's code, the text before its first colon, and
says the rest is in the stored row; a failed answer shows its code (an exception's type, or "unparseable"), never a
provider's message. The hunter's own text is shown as the hunter received it, in a fence longer than any run of
backticks in it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .labels import label_rows
from .metric import _location_match
from .page_verdict import (
    ANNOTATION_STATES,
    ANSWER_CAUSES,
    INSTRUMENT_FAILURE,
    PERSON_CAUSES,
    TALLY_KEYS,
    TO_BE_READ,
    Answer,
    ExampleRun,
    PageInputs,
    Verdict,
    VotedLocation,
    answer_hits,
    decide,
    ordered_answers,
    page_inputs,
    reason_code,
    samples_text,
    shown_inputs,
    tally,
)
from .program import ANNOTATION_INPUTS, _function_key, render_rows
from .sampling_vote import TOLERANCE, majority
from .table import provenance_names

__all__ = [
    "ANNOTATION_STATES",
    "ANSWER_CAUSES",
    "INSTRUMENT_FAILURE",
    "PERSON_CAUSES",
    "TALLY_KEYS",
    "TO_BE_READ",
    "Answer",
    "ExampleRun",
    "PageInputs",
    "Verdict",
    "VotedLocation",
    "decide",
    "page_inputs",
    "reason_code",
    "render_page",
    "tally",
]


def _value(value: object) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _spans(spans: Iterable[Sequence[int]]) -> str:
    return ", ".join(f"{start} to {end}" for start, end in spans)


def _is_vulnerable(run: ExampleRun) -> bool:
    return run.change.get("kind") == "vulnerability"


def _ordered_vote(vote: Sequence[VotedLocation]) -> list[VotedLocation]:
    return sorted(vote, key=lambda location: (location.path, location.line))


def _ordered_rows(rows: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(rows, key=lambda row: (str(row.get("path")), int(row.get("line") or 0), _function_key(row)))


def _labelled_flags(change: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> list[bool]:
    """Whether each row is of the labelled function, by the rule that labels the table's rows."""
    if change.get("kind") != "vulnerability":
        return [False] * len(rows)
    return [labelled.get("label") == 1 for labelled in label_rows(rows, change)]


def _changed_lines(change: Mapping[str, Any]) -> str:
    files = sorted(change.get("files") or (), key=lambda file: str(file.get("path")))
    return "; ".join(f"{file.get('path')} {_spans(file.get('head_lines') or ())}" for file in files) or "none"


def _header(run: ExampleRun) -> str:
    record = run.record
    case = run.change.get("case_id") or run.change.get("id")
    lines = [
        f"# {case}, arm {run.arm}",
        "",
        f"- book digest: {run.book_digest}",
        f"- repository: {run.change.get('repo')}",
        f"- base: {run.change.get('base')}",
        f"- head: {run.change.get('head')}",
        f"- kind: {run.change.get('kind')}",
        f"- producers masked in this arm: {', '.join(sorted(record.get('mask') or ())) or 'none'}",
        f"- inputs the hunter received: {', '.join(sorted(record.get('inputs_present') or ())) or 'none'}",
        f"- run status: {record.get('status')}",
        f"- spend: {_value(record.get('usd'))} USD",
    ]
    return "\n".join(lines) + "\n"


def _label(change: Mapping[str, Any]) -> str:
    if change.get("kind") != "vulnerability":
        lines = ["- none: an ordinary change, so a location the vote carries is a suspicion"]
    else:
        lines = [
            f"- family: {change.get('family')}",
            f"- function: {change.get('function')}, {change.get('path')} lines {_spans([change.get('function_lines') or (0, 0)])}",
        ]
    lines.append(f"- changed lines at head: {_changed_lines(change)}")
    if change.get("kind") == "vulnerability":
        lines += [f"- label source: {change.get('label_source')}", f"- language: {change.get('language')}"]
    return "## Label\n\n" + "\n".join(lines) + "\n"


def _fenced(text: str) -> str:
    """A fence one backtick longer than the longest run of backticks in `text` (at least three), so it holds."""
    longest = run = 0
    for character in text:
        run = run + 1 if character == "`" else 0
        longest = max(longest, run)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def _row_text(run: ExampleRun, row: Mapping[str, Any], name: str) -> str:
    """The text the hunter received for this row's function, as `render_rows` renders it."""
    return render_rows(run.change, [row], {}, mask=run.record.get("mask") or ())[name]


def _provenance(row: Mapping[str, Any], producer: str) -> list[str]:
    lines = []
    for name in provenance_names(producer):
        column = f"provenance.{producer}.{name}"
        if column not in row:
            lines.append(f"- {name}: not recorded")
        else:
            lines.append(f"- {name}: {reason_code(row[column]) if name == 'reason' else _value(row[column])}")
    return lines


def _annotation(run: ExampleRun, name: str, producer: str, shown: Mapping[str, str]) -> str:
    head = f"### {name} (producer {producer})\n\n"
    if name not in shown:
        return head + "masked in this arm: the hunter did not receive it\n"
    blocks = [f"{len(shown[name].encode('utf-8'))} bytes shown to the hunter for this change"]
    if _is_vulnerable(run):
        blocks.append(f"state of the labelled function's annotation: {_value(run.annotation.get(producer))}")
    rows = _ordered_rows(run.rows)
    for row, labelled in zip(rows, _labelled_flags(run.change, rows), strict=True):
        title = f"#### {_function_key(row)}, line {row.get('line')}" + (", labelled" if labelled else "")
        blocks += [title, "\n".join(_provenance(row, producer)), _fenced(_row_text(run, row, name))]
    return head + "\n\n".join(blocks) + "\n"


def _annotations(run: ExampleRun, shown: Mapping[str, str]) -> str:
    if run.record.get("status") == INSTRUMENT_FAILURE:
        return "## Annotations\n\nnone shown: the run failed before the hunter received its inputs\n"
    parts = [_annotation(run, name, producer, shown) for name, producer in ANNOTATION_INPUTS.items()]
    return "## Annotations\n\n" + "\n".join(parts)


def _finding_lines(change: Mapping[str, Any], finding: Mapping[str, Any]) -> list[str]:
    line = f"- {finding.get('path')}:{finding.get('line')} {finding.get('family')}"
    if finding.get("unknown_reason"):
        line += f" (reported {finding.get('reported_family')}: {finding.get('unknown_reason')})"
    line += f", confidence {_value(finding.get('confidence'))}"
    if change.get("kind") == "vulnerability":
        at_label = _location_match(change, finding, TOLERANCE)
        same_family = finding.get("family") == change.get("family")
        line += f"; at the labelled location: {'yes' if at_label else 'no'}; family of the label: {'yes' if same_family else 'no'}"
    rationale = " ".join(str(finding.get("rationale") or "").split())
    return [line, f"  rationale: {rationale}"] if rationale else [line]


def _failed(answer: Answer) -> str:
    code = reason_code(answer.failure)
    if answer.failure == "unparseable":
        return f"failed: {code}; the answer could not be parsed, so it names nothing\n"
    return f"failed: {code}; the call gave no answer, so it names nothing\n"


def _answer(change: Mapping[str, Any], index: int, answer: Answer, hitting: Sequence[int] | None) -> str:
    head = f"### Answer {index}, sample {answer.sample}\n\n"
    if answer.failed:
        return head + _failed(answer)
    lines = [] if hitting is None else [f"hits the label: {'yes' if answer.sample in hitting else 'no'}", ""]
    if not answer.findings:
        return head + "\n".join([*lines, "no findings"]) + "\n"
    return head + "\n".join([*lines, *(text for finding in answer.findings for text in _finding_lines(change, finding))]) + "\n"


def _answers(run: ExampleRun) -> str:
    if run.record.get("status") == INSTRUMENT_FAILURE:
        return "## Answers\n\nnone: the run failed before the hunter was asked\n"
    if not run.answers:
        return "## Answers\n\nnone\n"
    hitting = answer_hits(run.change, run.answers) if _is_vulnerable(run) else None
    ordered = ordered_answers(run.answers)
    return "## Answers\n\n" + "\n".join(_answer(run.change, index, answer, hitting) for index, answer in enumerate(ordered, start=1))


def _families(location: VotedLocation) -> str:
    return ", ".join(f"{family} ({answers})" for family, answers in location.families)


def _vote(run: ExampleRun) -> str:
    if run.record.get("status") == INSTRUMENT_FAILURE:
        return "## Vote\n\nnone: the run failed before the hunter was asked\n"
    lines = [
        f"- {location.path}:{location.line}: named by {location.agreeing} of {location.samples} answers, "
        + ("counts" if location.counts else "does not count")
        + f"; families: {_families(location)}"
        for location in _ordered_vote(run.vote)
    ]
    note = (
        "\n\nThe vote is the answers' agreement; it decides no hit (each answer is read against the label)." if _is_vulnerable(run) else ""
    )
    return "## Vote\n\n" + ("\n".join(lines) or "the answers name no location") + note + "\n"


def _rows_at(rows: Sequence[Mapping[str, Any]], path: str, line: int) -> list[Mapping[str, Any]]:
    def holds(row: Mapping[str, Any]) -> bool:
        span = row.get("feature.source.span")
        return row.get("line") == line or bool(span and span[0] <= line <= span[1])

    return [row for row in _ordered_rows(rows) if row.get("path") == path and holds(row)]


def _suspicion(run: ExampleRun, location: VotedLocation, shown: Mapping[str, str]) -> str:
    """Requirement 3.3: the suspicion and what each annotation said at that location."""
    families = ", ".join(family for family, _ in location.families)
    lines = [f"### Suspicion at {location.path}:{location.line}, {families}", ""]
    rows = _rows_at(run.rows, location.path, location.line)
    for name in ANNOTATION_INPUTS:
        if name not in shown:
            lines.append(f"- {name}: masked in this arm")
        elif not rows:
            lines.append(f"- {name}: no row of this change holds this line, so the hunter received no annotation here")
        for row in rows if name in shown else ():
            lines += [f"- {name} at {_function_key(row)}, line {row.get('line')}:", "", _fenced(_row_text(run, row, name))]
    return "\n".join(lines) + "\n"


def _scored_lines(run: ExampleRun, verdict: Verdict) -> list[str]:
    """For a vulnerable example scored: the annotation state over the arm and per producer, and the answers that hit."""
    per_producer = ", ".join(f"{producer}: {_value(run.annotation.get(producer))}" for producer in sorted(ANNOTATION_INPUTS.values()))
    need = majority(len(run.answers))
    return [
        f"- annotation of the labelled function: {verdict.annotation} ({per_producer})",
        f"- answers that hit the label: {samples_text(verdict.hits)}, {len(verdict.hits)} of {len(run.answers)} ({need} needed)",
    ]


def _outcome(run: ExampleRun, verdict: Verdict, shown: Mapping[str, str]) -> str:
    lines = [f"- outcome: {verdict.outcome}"]
    if verdict.annotation is not None:
        lines += _scored_lines(run, verdict)
    if verdict.cause is not None:
        lines.append(f"- answer-side cause: {verdict.cause}")
    lines.append(f"- why: {verdict.why}")
    if verdict.outcome == "miss" and verdict.cause != TO_BE_READ:
        lines.append(f"- also holds: {', '.join(verdict.also) or 'none'}")
    section = "## Outcome\n\n" + "\n".join(lines) + "\n"
    if verdict.outcome != "suspicion":
        return section
    suspicions = [_suspicion(run, location, shown) for location in _ordered_vote(run.vote) if location.counts]
    return "\n".join([section, *suspicions])


def render_page(run: ExampleRun) -> str:
    """The page of one example in one arm (Requirement 3.1), from its stored records alone."""
    shown = shown_inputs(run)
    verdict = decide(run)
    sections = [_header(run), _label(run.change), _annotations(run, shown), _answers(run), _vote(run), _outcome(run, verdict, shown)]
    return "\n".join(sections)

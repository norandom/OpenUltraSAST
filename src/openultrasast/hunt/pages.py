"""One page per example and arm: what the driver received, what it answered, hit or miss, and why it missed.

Design "Pages", Requirements 3.1 to 3.4. A page is a pure function of stored records: the book example (the label),
the table rows of its change (the annotations and their provenance), the run record (mask, inputs shown, status,
spend), the answers and the vote. It starts no engine, calls no model, reads no clock and names no host path, and it
orders everything it lists, so a page is byte-stable. The format is Markdown that reads as plain text in a terminal
(design: "One Markdown file per example and arm under the run directory"); where the file goes is task 3.3's.

The annotation text on a page is what `program.render_rows` gave the hunter, never a second rendering of it; its byte
count is that of the whole input the hunter received in this arm. A record whose inputs are not the ones its mask
renders over the rows is refused, so a page never describes one arm with another arm's records. The hit rule is
`metric.search_outcome` (a finding of the label's family within ten lines of the labelled location), applied to the
locations the vote carries.

Miss causes (Requirement 3.2, the closed list): no annotation; annotation wrong; annotation right and not used; wrong
family; wrong location. design.md "Pages" sets three from the records and leaves two to a person. They are checked in
the order of the list, and the first that holds is the cause; the others that hold are kept as "also holds":

1. "no annotation": the hunter received no annotation of the labelled function. The arm shows no annotation input
   (its mask drops both producers); or no row of the change is the labelled function (the rule of `labels.label_rows`);
   or, for every annotation input the arm shows and every labelled row, the row holds no answer of that producer:
   its provenance is not ok (failed), or a cause statement stands where the answer would be. A row of the `joern`
   producer that reads "no source-to-sink path" beside a dominance answer holds an answer (design: "no path" is the
   result of a query that ran), so it is not "no annotation".
2. "wrong family": a location the vote carries lies at the label (`metric._location_match`), and none of those has
   the label's family.
3. "wrong location": a location the vote carries has the label's family, and no location the vote carries lies at
   the label.

The spec gives no order of precedence; the list's order is used because it runs from the input to the answer: a miss
whose annotation never arrived says nothing about whether the annotation helps, which is the question of E1. When
none of the three holds, the cause is "to be read": "annotation wrong" and "annotation right and not used" need a
person, are never guessed, and `tally` counts them apart until a person sets them (Requirement 3.4).

A raw reason can carry a host path (`source_unreadable: OSError: ... '/home/...'`, `engine_build_refused: <the
backend's words>`), and pages are published under `benchmarks/measurements/` (Requirement 6.8). So a page shows a
reason's code, the text before its first colon, and says the rest is in the stored row. The hunter's own text is shown
as the hunter received it: it carries the closed-list statement of a failed annotation, never the raw reason of a
`joern` row.

The answers and the vote are taken as plain values (`Answer`, `VotedLocation`), the shapes of design.md "Sampling",
so this module does not import the sampling module of task 3.1; the join is a conversion at the caller.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .labels import label_rows
from .metric import _location_match, search_outcome
from .program import ANNOTATION_INPUTS, _function_key, render_rows
from .table import FEATURE_NAMES, provenance_names

TOLERANCE = 10
MISS_CAUSES = ("no annotation", "annotation wrong", "annotation right and not used", "wrong family", "wrong location")
DECIDED_CAUSES = ("no annotation", "wrong family", "wrong location")
PERSON_CAUSES = ("annotation wrong", "annotation right and not used")
TO_BE_READ = "to be read"
INSTRUMENT_FAILURE = "instrument_failure"


@dataclass(frozen=True)
class Answer:
    """One answer of the program: its sample index and its findings (path, line, family, confidence, rationale)."""

    sample: int
    findings: tuple[Mapping[str, Any], ...] = ()
    parse_failed: bool = False


@dataclass(frozen=True)
class VotedLocation:
    """One location the answers named, as the vote of task 3.1 returns it: how many of the samples named it, and
    whether it counts. The page does not vote again; it reads `counts` as given."""

    path: str
    line: int
    family: str
    agreeing: int
    samples: int
    counts: bool
    function: str | None = None

    def finding(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line, "family": self.family, "function": self.function}


@dataclass(frozen=True)
class ExampleRun:
    """The stored records of one example in one arm."""

    arm: str
    book_digest: str
    change: Mapping[str, Any]
    rows: Sequence[Mapping[str, Any]]
    record: Mapping[str, Any]
    answers: Sequence[Answer]
    vote: Sequence[VotedLocation]


@dataclass(frozen=True)
class Verdict:
    """Hit, miss, suspicion, no suspicion or instrument failure; for a miss its cause, why, and the others that hold."""

    outcome: str
    cause: str | None = None
    why: str = ""
    also: tuple[str, ...] = ()


# ---- deciding ----


def _counted(vote: Sequence[VotedLocation]) -> list[dict[str, Any]]:
    return [location.finding() for location in _ordered_vote(vote) if location.counts]


def _ordered_vote(vote: Sequence[VotedLocation]) -> list[VotedLocation]:
    return sorted(vote, key=lambda location: (location.path, location.line, location.family))


def _ordered_rows(rows: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(rows, key=lambda row: (str(row.get("path")), int(row.get("line") or 0), _function_key(row)))


def _labelled_flags(change: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> list[bool]:
    """Whether each row is of the labelled function, by the rule that labels the table's rows."""
    if change.get("kind") != "vulnerability":
        return [False] * len(rows)
    return [labelled.get("label") == 1 for labelled in label_rows(rows, change)]


def reason_code(reason: object) -> str:
    """A recorded reason as a page shows it: the code before the first colon; the rest stays in the stored row."""
    if reason is None:
        return "none"
    text = str(reason)
    code = text.split(":", 1)[0].strip()
    return text if code == text else f"{code} (the rest of the reason is in the stored row)"


def _stand_in(row: Mapping[str, Any], producer: str) -> str | None:
    """None when the row holds an answer of `producer`; otherwise what stood in its place."""
    columns = [column for name in FEATURE_NAMES[producer] if (column := f"feature.{producer}.{name}") in row]
    if not columns:
        return "not computed"
    statement = next((row[column] for column in columns if isinstance(row[column], str)), None)
    if row.get(f"provenance.{producer}.ok") is not True:
        return f"annotation failed: {statement if statement is not None else reason_code(row.get(f'provenance.{producer}.reason'))}"
    if any(isinstance(row[column], list) for column in columns):
        return None
    return statement if statement is not None else "no answer"


def _no_annotation(run: ExampleRun, shown: Mapping[str, str]) -> str | None:
    inputs = [(name, producer) for name, producer in ANNOTATION_INPUTS.items() if name in shown]
    if not inputs:
        return "this arm shows the hunter no annotation input"
    rows = _ordered_rows(run.rows)
    labelled = [row for row, flag in zip(rows, _labelled_flags(run.change, rows), strict=True) if flag]
    if not labelled:
        return "no row of this change is the labelled function"
    stand_ins = []
    for name, producer in inputs:
        for row in labelled:
            stand_in = _stand_in(row, producer)
            if stand_in is None:
                return None
            stand_ins.append(f"{name} at {_function_key(row)}, line {row.get('line')}: {stand_in}")
    return "the hunter received no annotation of the labelled function: " + "; ".join(stand_ins)


def _wrong_family(change: Mapping[str, Any], counted: Sequence[Mapping[str, Any]]) -> str | None:
    at_label = [finding for finding in counted if _location_match(change, finding, TOLERANCE)]
    if not at_label or any(finding["family"] == change.get("family") for finding in at_label):
        return None
    named = ", ".join(f"{finding['path']}:{finding['line']}" for finding in at_label)
    families = ", ".join(sorted({str(finding["family"]) for finding in at_label}))
    return f"the vote carries {named} at the labelled location as {families}, not {change.get('family')}"


def _wrong_location(change: Mapping[str, Any], counted: Sequence[Mapping[str, Any]]) -> str | None:
    same_family = [finding for finding in counted if finding["family"] == change.get("family")]
    if not same_family or any(_location_match(change, finding, TOLERANCE) for finding in counted):
        return None
    named = ", ".join(f"{finding['path']}:{finding['line']}" for finding in same_family)
    return (
        f"the vote carries {change.get('family')} at {named}, "
        f"and no location it carries lies within {TOLERANCE} lines of the labelled function"
    )


def _miss(run: ExampleRun, counted: Sequence[Mapping[str, Any]], shown: Mapping[str, str]) -> Verdict:
    checks = (
        ("no annotation", _no_annotation(run, shown)),
        ("wrong family", _wrong_family(run.change, counted)),
        ("wrong location", _wrong_location(run.change, counted)),
    )
    held = [(cause, why) for cause, why in checks if why is not None]
    if not held:
        why = (
            "the hunter received an annotation of the labelled function, and the vote carries no location of the label's "
            'family and none at the label; the records do not decide between "annotation wrong" and "annotation right '
            'and not used", so a person sets the cause'
        )
        return Verdict("miss", TO_BE_READ, why)
    (cause, why), *rest = held
    return Verdict("miss", cause, why, tuple(other for other, _ in rest))


def _shown(run: ExampleRun) -> dict[str, str]:
    """The inputs the hunter received in this arm, rendered as the hunter received them; none when the run failed."""
    if run.record.get("status") == INSTRUMENT_FAILURE:
        return {}
    shown = render_rows(run.change, run.rows, {}, mask=run.record.get("mask") or ())
    if sorted(shown) != sorted(run.record.get("inputs_present") or ()):
        raise ValueError("the record's inputs are not the inputs its mask renders: these records are not of one run")
    return shown


def decide(run: ExampleRun) -> Verdict:
    """The outcome of one example in one arm and, for a miss, the cause the records decide or "to be read"."""
    if run.record.get("status") == INSTRUMENT_FAILURE:
        failure = (run.record.get("instrument") or {}).get("failure")
        why = f"the run recorded {reason_code(failure)}; the example is not scored and is counted apart (Requirement 4.7)"
        return Verdict("instrument failure", why=why)
    counted = _counted(run.vote)
    if run.change.get("kind") != "vulnerability":
        if not counted:
            return Verdict("no suspicion", why="the vote carries no location")
        plural = "location" if len(counted) == 1 else "locations"
        return Verdict("suspicion", why=f"the vote carries {len(counted)} {plural} on an ordinary change")
    if search_outcome(run.change, counted, tolerance=TOLERANCE).hit:
        why = f"a location the vote carries lies within {TOLERANCE} lines of the labelled function, with the label's family"
        return Verdict("hit", why=why)
    return _miss(run, counted, _shown(run))


TALLY_KEYS = (
    "hit",
    *(f"miss: {cause}" for cause in DECIDED_CAUSES),
    *(f"miss: {cause}" for cause in PERSON_CAUSES),
    f"miss: {TO_BE_READ}",
    "ordinary: suspicion",
    "ordinary: no suspicion",
    "instrument failure",
)


def tally(verdicts: Iterable[Verdict]) -> dict[str, int]:
    """Counts by outcome and cause. "to be read" is its own count, apart from the causes the records decided; the two
    causes a person sets are counted only once a person has set them (a verdict whose cause is one of them)."""
    counts = dict.fromkeys(TALLY_KEYS, 0)
    for verdict in verdicts:
        if verdict.outcome == "miss":
            key = f"miss: {verdict.cause}"
        elif verdict.outcome in ("suspicion", "no suspicion"):
            key = f"ordinary: {verdict.outcome}"
        else:
            key = verdict.outcome
        if key not in counts:
            raise ValueError(f"not an outcome or a cause of the closed list: {key}")
        counts[key] += 1
    return counts


# ---- rendering ----


def _value(value: object) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _spans(spans: Iterable[Sequence[int]]) -> str:
    return ", ".join(f"{start} to {end}" for start, end in spans)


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
    return f"```text\n{text}\n```"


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


def _answer(change: Mapping[str, Any], index: int, answer: Answer) -> str:
    head = f"### Answer {index}, sample {answer.sample}\n\n"
    if answer.parse_failed:
        return head + "the answer could not be parsed, so it names nothing\n"
    if not answer.findings:
        return head + "no findings\n"
    return head + "\n".join(line for finding in answer.findings for line in _finding_lines(change, finding)) + "\n"


def _answers(run: ExampleRun) -> str:
    if run.record.get("status") == INSTRUMENT_FAILURE:
        return "## Answers\n\nnone: the run failed before the hunter was asked\n"
    if not run.answers:
        return "## Answers\n\nnone\n"
    ordered = sorted(run.answers, key=lambda answer: answer.sample)
    return "## Answers\n\n" + "\n".join(_answer(run.change, index, answer) for index, answer in enumerate(ordered, start=1))


def _vote(run: ExampleRun) -> str:
    lines = [
        f"- {location.path}:{location.line} {location.family}: named by {location.agreeing} of {location.samples} answers, "
        + ("counts" if location.counts else "does not count")
        for location in _ordered_vote(run.vote)
    ]
    return "## Vote\n\n" + ("\n".join(lines) or "the answers name no location") + "\n"


def _rows_at(rows: Sequence[Mapping[str, Any]], path: str, line: int) -> list[Mapping[str, Any]]:
    def holds(row: Mapping[str, Any]) -> bool:
        span = row.get("feature.source.span")
        return row.get("line") == line or bool(span and span[0] <= line <= span[1])

    return [row for row in _ordered_rows(rows) if row.get("path") == path and holds(row)]


def _suspicion(run: ExampleRun, location: VotedLocation, shown: Mapping[str, str]) -> str:
    """Requirement 3.3: the suspicion and what each annotation said at that location."""
    lines = [f"### Suspicion at {location.path}:{location.line}, {location.family}", ""]
    rows = _rows_at(run.rows, location.path, location.line)
    for name in ANNOTATION_INPUTS:
        if name not in shown:
            lines.append(f"- {name}: masked in this arm")
        elif not rows:
            lines.append(f"- {name}: no row of this change holds this line, so the hunter received no annotation here")
        for row in rows if name in shown else ():
            lines += [f"- {name} at {_function_key(row)}, line {row.get('line')}:", "", _fenced(_row_text(run, row, name))]
    return "\n".join(lines) + "\n"


def _outcome(run: ExampleRun, verdict: Verdict, shown: Mapping[str, str]) -> str:
    lines = [f"- outcome: {verdict.outcome}"]
    if verdict.cause is not None:
        lines.append(f"- cause: {verdict.cause}")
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
    shown = _shown(run)
    verdict = decide(run)
    sections = [_header(run), _label(run.change), _annotations(run, shown), _answers(run), _vote(run), _outcome(run, verdict, shown)]
    return "\n".join(sections)

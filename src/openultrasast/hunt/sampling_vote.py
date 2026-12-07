"""Reading three answers to one question: whether they find the label, and where they agree (design.md Amendment 15).

Two rules over the answers `sampling.ask` returns, which can disagree:

- The hit rule, Requirement 6.3 word for word: an example is found when a majority of its answers (two of three) each
  hit the label by the metric's rule (`metric.search_outcome`: a finding of the label's family within ten lines of
  the labelled location, or inside the labelled function). `hits` and `found` apply it; nothing else does.
- The vote, agreement among the answers: a location counts when a majority of the answers name it within ten lines.
  It is the view a page shows, and it counts the suspicions on an ordinary change; it decides no hit.

Answers at lines 6 and 24 around a label at 15 are found and agree on nothing; two answers that agree at 40, away from
the label, are not found. A failed answer names nothing and hits nothing, and still counts among the answers.

Split out of `sampling.py` in task 3.4: this module reads stored answers and decides nothing about what is stored, so
it is not in the stored answer's key (`sampling_request.ANSWER_CODE_MODULES`).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .metric import search_outcome

TOLERANCE = 10


def majority(answers: int) -> int:
    """How many of `answers` are a strict majority: two of three. The one count both rules read."""
    return answers // 2 + 1


def field_of(value: object, name: str, default: Any = None) -> Any:
    """A field of an answer or a finding, from a mapping (a stored record) or an object (a `dspy.Prediction`)."""
    return value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)


def names_location(finding: object) -> bool:
    """A finding names a location when it has a path and a positive line; otherwise it is `unlocated`."""
    path, line = field_of(finding, "path"), field_of(finding, "line")
    return isinstance(path, str) and bool(path) and isinstance(line, int) and not isinstance(line, bool) and line > 0


def findings_of(answer: object) -> list[Mapping[str, Any]]:
    """The findings of an answer as the metric reads them (mappings; `ask` returns them so); a failed answer has none,
    whatever it carries."""
    if field_of(answer, "failed", False):
        return []
    findings = field_of(answer, "findings", None) or []
    return [finding if isinstance(finding, Mapping) else finding.model_dump() for finding in findings]


# --- The hit rule -----------------------------------------------------------------------------------------------


def hits(change: Mapping[str, Any], answers: Sequence[Any], tolerance: int = TOLERANCE) -> tuple[int, ...]:
    """The positions of the answers that hit the label by `metric.search_outcome`, in order."""
    return tuple(
        position for position, answer in enumerate(answers) if search_outcome(change, findings_of(answer), tolerance=tolerance).hit
    )


def found(change: Mapping[str, Any], answers: Sequence[Any], tolerance: int = TOLERANCE) -> bool:
    """Requirement 6.3: the example is found when a majority of its answers (two of three) each hit the label."""
    return len(hits(change, answers, tolerance)) >= majority(len(answers))


# --- The vote ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class NamedLocation:
    """One (path, line) some answer named, the answers that name it within the tolerance, and their families."""

    path: str
    line: int
    answers: tuple[int, ...]
    share: float
    counts: bool
    families: tuple[tuple[str, int], ...]

    def as_dict(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line, "answers": list(self.answers), "share": self.share,
                "counts": self.counts, "families": dict(self.families)}  # fmt: skip


@dataclass(frozen=True)
class Vote:
    answers: int
    failed: int
    need: int
    tolerance: int
    unlocated: int
    locations: tuple[NamedLocation, ...]

    @property
    def counted(self) -> tuple[NamedLocation, ...]:
        return tuple(location for location in self.locations if location.counts)

    def as_dict(self) -> dict[str, Any]:
        head = {"answers": self.answers, "failed": self.failed, "need": self.need, "tolerance": self.tolerance}
        return {**head, "unlocated": self.unlocated, "locations": [location.as_dict() for location in self.locations]}


Named = list[set[tuple[str, int, str]]]


def _named(predictions: Sequence[Any]) -> tuple[Named, int, int]:
    """Per answer the set of (path, line, family) it names; a failed answer names nothing. Also failed and unlocated."""
    named: Named = []
    failed = unlocated = 0
    for prediction in predictions:
        places: set[tuple[str, int, str]] = set()
        if field_of(prediction, "failed", False):
            failed += 1
        else:
            for finding in field_of(prediction, "findings", None) or []:
                if names_location(finding):
                    places.add((field_of(finding, "path"), field_of(finding, "line"), str(field_of(finding, "family") or "unknown")))
                else:
                    unlocated += 1
        named.append(places)
    return named, failed, unlocated


def _location(path: str, line: int, named: Named, tolerance: int, need: int) -> NamedLocation:
    families: Counter[str] = Counter()
    answers = []
    for index, places in enumerate(named):
        near = {family for place_path, place_line, family in places if place_path == path and abs(place_line - line) <= tolerance}
        if near:
            answers.append(index)
            families.update(near)
    return NamedLocation(path, line, tuple(answers), len(answers) / len(named), len(answers) >= need, tuple(sorted(families.items())))


def vote(predictions: Sequence[Any], tolerance: int = TOLERANCE) -> Vote:
    """Every location any answer names, with the share of answers that name it within `tolerance` lines.

    A location counts when a strict majority of the answers name it (two of three): same path, lines at most
    `tolerance` apart -- the line rule of `metric.search_outcome` (`start - tolerance <= line <= end + tolerance`)
    with one line on each side. Each named (path, line) is its own location and its support is read directly, never
    through a third location: of 10, 19 and 28, 10 and 28 do not agree, so 10 and 28 count with two answers each and
    19 with three. An answer counts once per location however often it names it. A failed answer names nothing and
    still counts among the answers. A finding without a path or a positive line names no location (`unlocated`).
    Function names are not read: the program's answer names a path and a line. Ordered by path, then line. Every
    family the answers named near a location is kept with the number of answers that named it there."""
    if tolerance < 0:
        raise ValueError("location tolerance cannot be negative")
    named, failed, unlocated = _named(predictions)
    need = majority(len(named))
    places = sorted({(path, line) for answer in named for path, line, _ in answer})
    locations = tuple(_location(path, line, named, tolerance, need) for path, line in places)
    return Vote(len(named), failed, need, tolerance, unlocated, locations)

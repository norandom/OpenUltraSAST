"""The subject of a row's two questions: the asked file and the span of the changed code in it, decorators included.

Decorator lines and module-level lines (design.md, Amendment 4, decided 2026-12-05). A source span
starts at the `def` or at the method's name, never at the decorators written above it, so before
task 2.5 a changed `@login_required` was a module-level location and read "no source-to-sink path"
with an empty dominance answer while its function held both. A changed decorator line now belongs
to the function it decorates: the subject is that function, asked by its name and span exactly as
a line of its body is, so the two share one key; the decorators are part of the subject's content
(`_subject_digest`), and rows are still placed by the function's own lines. The decorators are read
from the same parser as the spans (`_decorated`): Python's `decorated_definition`, the decorators
before a TypeScript method in its class body, and those of a TypeScript class field whose value is
the function. Joern starts a decorated TypeScript method or accessor at its first decorator, not at its
name, so `_resolved` also takes a method of the graph that starts among the subject's decorators and runs
into its lines; a field that holds a function and a Python function start where the source span does
(measured in the image, 2026-12-06). A class decorator decorates no function. Every other line outside every function and
anonymous span keeps the module-level rule: the subject is the file's lines outside every such span,
so a module-level location takes only rows whose line lies there and can never be credited with a
function's flow. A row whose own line is a decorator line is such a row: the decorator call runs in
the module, when the function is defined.

The row and the cache key both read `_asked` through this module (`asked_subject._asked`), so one replacement reaches
both: the in-image tests ask the real engine about a name the graph does not hold that way.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from ... import source
from ...semantic.cst import parse_function_nodes
from ..producers import Context
from . import shared

_SCOPED_KINDS = ("function", "anonymous")


@dataclass(frozen=True)
class _Asked:
    """The subject of one row's two questions: a file, and the span of the changed code in it.

    `start` and `end` are the `function` or `anonymous` source span of the function whose decorators
    hold the location (design.md, Amendment 4), else the innermost such span holding it; `name` is that
    span's name for a `function` and empty otherwise, and it is what both queries are sent, but for a repeated
    method name, whose taint query is sent the graph's numbered name (`engine_answers._resolved`). `head` is
    where the subject's text starts: its first decorator line, or `start` when none is written above it.
    Rows are still placed by `start` and `end`, the function's own lines. With no such span the location
    is module-level: `start`, `end` and `head` are None and `spans` lists every function and anonymous
    span of the file, whose lines are then outside the subject.
    """

    path: str
    name: str
    start: int | None
    end: int | None
    spans: tuple[tuple[int, int], ...] = ()
    head: int | None = None


# Decorators (design.md, Amendment 4). A source span starts at the `def` or at the method's name, never at the
# decorators written above it: Python's tree holds them beside the function in a `decorated_definition`, TypeScript's
# beside the method in the class body, and a TypeScript class field holds those of the arrow function that is its
# value. A JavaScript method holds its own, so its span already starts at them.
_DECORATOR = "decorator"
_DECORATED_HOLDERS = frozenset({"decorated_definition", "public_field_definition", "field_definition"})
_DECORATORS_KEY = "joern_decorators"


@dataclass(frozen=True)
class _Decorated:
    """A function with decorators written above it: the first decorator line, and the function's own first and last."""

    first: int
    start: int
    end: int


def _decorators_above(node: Any) -> int | None:
    """The first line of the decorators written above a function's syntax node, or None when none is.

    They are the decorators of the node itself, of the node that holds it with them (`_DECORATED_HOLDERS`), and the
    decorators directly before that holder among its siblings, comments between them allowed.
    """
    holder = node.parent if node.parent is not None and node.parent.type in _DECORATED_HOLDERS else node
    owners = (node,) if holder is node else (holder, node)
    found = [child for owner in owners for child in owner.named_children if child.type == _DECORATOR]
    sibling = holder.prev_named_sibling
    while sibling is not None and sibling.type in (_DECORATOR, "comment"):
        if sibling.type == _DECORATOR:
            found.append(sibling)
        sibling = sibling.prev_named_sibling
    start = int(node.start_point[0]) + 1
    first = min((int(decorator.start_point[0]) + 1 for decorator in found), default=start)
    return first if first < start else None


def _decorated(path: str, ctx: Context) -> tuple[_Decorated, ...]:
    """The functions of `path` with decorators written above them, once per file and change.

    Read from the same parser as the source spans (`semantic.cst`); a file without a grammar, or one the parser
    rejects, has none, and its decorator lines keep the module-level rule.
    """
    found: dict[str, tuple[_Decorated, ...]] = ctx.__dict__.setdefault(_DECORATORS_KEY, {})
    if path not in found:
        language = source.canonical_language(shared.detect_language(ctx.root / path))
        decorated = []
        for node in parse_function_nodes(path, ctx.read(path), language):
            first = _decorators_above(node)
            if first is not None:
                decorated.append(_Decorated(first, int(node.start_point[0]) + 1, int(node.end_point[0]) + 1))
        found[path] = tuple(decorated)
    return found[path]


def _innermost(spans: Sequence[source.FunctionRange]) -> source.FunctionRange | None:
    return min(spans, key=lambda candidate: candidate.end - candidate.start) if spans else None


def _subject_span(line: int, scoped: Sequence[source.FunctionRange], decorated: Sequence[_Decorated]) -> source.FunctionRange | None:
    """The span the question is about: the function whose decorators hold `line`, else the innermost span holding it.

    A decorator line belongs to the function it decorates (Amendment 4), even when another function's span holds it
    (a decorated function nested in another, an arrow written inside a decorator's arguments).
    """
    owners = {(item.start, item.end) for item in decorated if item.first <= line < item.start}
    by_decorator = _innermost([span for span in scoped if (span.start, span.end) in owners])
    return by_decorator or _innermost([span for span in scoped if span.start <= line <= span.end])


def _asked(path: str, line: int, ctx: Context) -> _Asked:
    """The asked subject of `path:line`, from the source's own ranges (the producer's question, not the engine's)."""
    scoped = [span for span in ctx.ranges(path) if span.kind in _SCOPED_KINDS]
    spans = tuple((span.start, span.end) for span in scoped)
    decorated = _decorated(path, ctx)
    normalised = path.removeprefix("./")
    span = _subject_span(line, scoped, decorated)
    if span is None:
        return _Asked(normalised, "", None, None, spans)
    head = min((item.first for item in decorated if (item.start, item.end) == (span.start, span.end)), default=span.start)
    return _Asked(normalised, span.name if span.kind == "function" else "", span.start, span.end, spans, head)

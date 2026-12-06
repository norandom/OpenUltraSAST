"""Repeated method names (task 2.8, design.md Amendment 10): Joern's numbered name resolves a named subject on its own lines.

Measured in the shipped image on 2026-12-06 (context rows of `dominance.sc`, name and lines): Joern names the first
method of a name in one scope (a class, a file) by the name and every later one by the name and a number, `value`
then `value1`, `find`, `find1`, `find2`, skipping a number a method of the scope already holds; the source ranges
name both `value`. Each row starts on its method's first line, or on its first decorator, and ends on its last.
"""

import dataclasses

import pytest
from hunt_annotations_fixtures import (
    _CENSUS,
    _IMAGE_DIGEST,
    JS_INNER_SAME_NAME,
    PY_INNER_FUNCTION,
    TS_DECORATED_ACCESSORS,
    TS_ENCLOSED,
    TS_OBJECT_SAME_NAME,
    _Answering,
    _ask,
    _cached_tree,
    _CountingAnswers,
    _flow_at,
    _method,
    _run,
    _stub_frontends,
    _taint_answer,
    repository,
)

from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import asked_subject, engine_answers, shared
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

TS_ACCESSORS = """import * as fs from "fs";
declare const req: any;

export class Plain {
  get value(): string {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  set value(v: string) {
    this.cache = fs.readFileSync("/s/" + req.query.s, "utf8") + v;
  }
}
"""

# As the image reports TS_ACCESSORS: the getter is `value` 5-7, the setter `value1` 8-10.
_ACCESSORS_CONTEXT = [
    {"kind": "context_summary"},
    _method("acc.ts", ":program", 1, 12),
    _method("acc.ts", "<init>", 4, 11),
    _method("acc.ts", "value", 5, 7),
    _method("acc.ts", "value1", 8, 10),
]

_ACCESSORS_TAINT = _taint_answer(_flow_at("acc.ts", 6, "value"), _flow_at("acc.ts", 9, "value1"))


TS_OVERLOADS = """import * as fs from "fs";
declare const req: any;

export class Repo {
  find(a: string): string;
  find(a: number): number;
  find(a: any): any {
    return fs.readFileSync("/f/" + req.query.f, "utf8");
  }
}

export function load(a: string): string;
export function load(a: any): any {
  return fs.readFileSync("/l/" + req.query.l, "utf8");
}
"""

# As the image reports TS_OVERLOADS: each signature is a method of its own line, the implementation the last number.
_OVERLOADS_CONTEXT = [
    {"kind": "context_summary"},
    _method("over.ts", ":program", 1, 16),
    _method("over.ts", "<init>", 4, 10),
    _method("over.ts", "find", 5, 5),
    _method("over.ts", "find1", 6, 6),
    _method("over.ts", "find2", 7, 9),
    _method("over.ts", "load", 12, 12),
    _method("over.ts", "load1", 13, 15),
]


class _Recording(_Answering):
    """A scripted engine that keeps every command it is handed, the query parameters among them."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append([str(part) for part in command])
        return super().__call__(command, **kwargs)


def _sent(engine, script):
    """The `function=` parameter of each query of `script` the engine was handed, in order."""
    return [
        next(part for part in command if part.startswith("function="))
        for command in engine.commands
        if any(part.endswith(script) for part in command)
    ]


def _subject(tmp_path, text, name, line):
    where = tmp_path / f"asked-{line}"
    where.mkdir()
    root, change = repository(where, text, name=name)
    asked = asked_subject._asked(name, line, Context(root, change))
    return asked.name, asked.start, asked.end, asked.head


class _ByName(_Recording):
    """A recording engine whose taint answer, like `taint.sc` (`labeledMethods`), holds only the flows and inventory
    rows of methods of the exact name it is sent (every method for an empty name), and always its closing marker."""

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if any(part.endswith("taint.sc") for part in parts):
            sent = next(part for part in parts if part.startswith("function=")).removeprefix("function=")
            kept = [
                row
                for row in self.taint
                if not sent
                or row.get("kind") == "operation_inventory_complete"
                or (row.get("sinkMethod") if "kind" not in row else row.get("inventoryMethod")) == sent
            ]
            self.commands.append(parts)
            self.queries.append("taint")
            return self._fenced(command, kept)
        return super().__call__(command, **kwargs)


def _recorded(tmp_path, monkeypatch, files, asks, taint, dominance, engine_type=_Recording):
    engines = []

    def build(**kwargs):
        engines.append(engine_type(**kwargs))
        return engines[-1]

    rows = _ask(tmp_path, monkeypatch, files, asks, taint=taint, dominance=dominance, engine_type=build)
    return rows, engines[0]


def test_a_setter_beside_its_getter_resolves_to_its_own_row_and_is_asked_by_its_numbered_name(tmp_path, monkeypatch):
    # The instrument: the source names the setter `value` (8-10); the getter is an anonymous span (5-7).
    assert _subject(tmp_path, TS_ACCESSORS, "acc.ts", 9) == ("value", 8, 10, 8)
    assert _subject(tmp_path, TS_ACCESSORS, "acc.ts", 6) == ("", 5, 7, 5)
    (getter, setter), engine = _recorded(
        tmp_path, monkeypatch, {"acc.ts": TS_ACCESSORS}, [("acc.ts", 6), ("acc.ts", 9)], _ACCESSORS_TAINT, _ACCESSORS_CONTEXT
    )
    for row in (getter, setter):
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.bytes_read"] > 0, row
    (flow,) = setter["feature.joern.flows"]
    assert "file acc.ts line 9 method value1" in flow
    (flow,) = getter["feature.joern.flows"]
    assert "file acc.ts line 6 method value" in flow
    # Dominance is asked first, by the name as asked; the taint query, which keeps only methods of the name it is
    # sent (`taint.sc`, `labeledMethods`), is sent the graph's name of the resolved row.
    assert _sent(engine, "dominance.sc") == ["function=", "function=value"]
    assert _sent(engine, "taint.sc") == ["function=", "function=value1"]


def test_an_overload_implementation_resolves_to_its_own_row(tmp_path, monkeypatch):
    # The instrument: the source names the implementation `load` (13-15); its signature on line 12 is no span.
    assert _subject(tmp_path, TS_OVERLOADS, "over.ts", 14) == ("load", 13, 15, 13)
    taint = _taint_answer(_flow_at("over.ts", 8, "find2"), _flow_at("over.ts", 14, "load1"))
    (row,), engine = _recorded(tmp_path, monkeypatch, {"over.ts": TS_OVERLOADS}, [("over.ts", 14)], taint, _OVERLOADS_CONTEXT)
    assert row["provenance.joern.ok"] is True, row
    (flow,) = row["feature.joern.flows"]
    assert "file over.ts line 14 method load1" in flow
    assert _sent(engine, "taint.sc") == ["function=load1"]


@pytest.mark.parametrize(
    "rows",
    [
        # The getter's row alone: the bare name on other lines.
        [_method("acc.ts", "value", 5, 7)],
        # A numbered row on the getter's lines (the numbering the other way round) and the getter's row.
        [_method("acc.ts", "value", 5, 7), _method("acc.ts", "value1", 5, 7)],
        # A numbered row of a later method of the scope, and one of a method of another scope.
        [_method("acc.ts", "value", 5, 7), _method("acc.ts", "value2", 11, 11), _method("acc.ts", "value1", 1, 3)],
        # A numbered row that starts on the setter's first line and ends before its last: a function written there.
        [_method("acc.ts", "value", 5, 7), _method("acc.ts", "value1", 8, 9)],
    ],
    ids=["getter-row", "numbered-on-getter-lines", "numbered-elsewhere", "numbered-ends-early"],
)
def test_a_row_of_the_other_method_of_the_name_never_resolves_the_setter(tmp_path, monkeypatch, rows):
    context = [{"kind": "context_summary"}, _method("acc.ts", ":program", 1, 12), _method("acc.ts", "<init>", 4, 11), *rows]
    (row,) = _ask(tmp_path, monkeypatch, {"acc.ts": TS_ACCESSORS}, [("acc.ts", 9)], taint=_ACCESSORS_TAINT, dominance=context)
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"
    assert row["feature.joern.flows"] == "function not found in graph"


JS_ACCESSORS = """const fs = require("fs");

class Plain {
  get value() {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  set value(v) {
    this.c = fs.readFileSync("/s/" + req.query.s, "utf8") + v;
  }
}

module.exports = { Plain };
"""


def test_a_getter_asked_by_name_is_never_resolved_by_its_setters_row(tmp_path, monkeypatch):
    # The instrument: in JavaScript the source names both accessors `value`, the getter 4-6, the setter 7-9.
    assert _subject(tmp_path, JS_ACCESSORS, "acc.js", 5) == ("value", 4, 6, 4)
    assert _subject(tmp_path, JS_ACCESSORS, "acc.js", 8) == ("value", 7, 9, 7)
    taint = _taint_answer(_flow_at("acc.js", 5, "value"), _flow_at("acc.js", 8, "value1"))
    head = [{"kind": "context_summary"}, _method("acc.js", ":program", 1, 13)]
    # The setter's numbered row alone resolves neither the getter nor, on other lines, anything but the setter.
    getter, setter = _ask(
        tmp_path,
        monkeypatch,
        {"acc.js": JS_ACCESSORS},
        [("acc.js", 5), ("acc.js", 8)],
        taint=taint,
        dominance=[*head, _method("acc.js", "value1", 7, 9)],
    )
    assert getter["provenance.joern.ok"] is False and getter["provenance.joern.reason"] == "dominance_function_unresolved", getter
    assert setter["provenance.joern.ok"] is True, setter
    (flow,) = setter["feature.joern.flows"]
    assert "file acc.js line 8 method value1" in flow


def test_a_function_really_named_with_the_numbered_name_resolves_only_on_the_asked_lines(tmp_path, monkeypatch):
    # The instrument: the setter is asked as `value` 9-11; `value1` is also the name of the function around it (4-13).
    assert _subject(tmp_path, TS_ENCLOSED, "enc.ts", 10) == ("value", 9, 11, 9)
    taint = _taint_answer(_flow_at("enc.ts", 7, "value"), _flow_at("enc.ts", 10, "value1"))
    head = [{"kind": "context_summary"}, _method("enc.ts", ":program", 1, 14), _method("enc.ts", "value", 6, 8)]
    # The function `value1` holds the setter's lines but does not start where the setter does: it is not the setter.
    (row,) = _ask(
        tmp_path, monkeypatch, {"enc.ts": TS_ENCLOSED}, [("enc.ts", 10)], taint=taint, dominance=[*head, _method("enc.ts", "value1", 4, 13)]
    )
    assert row["provenance.joern.ok"] is False and row["provenance.joern.reason"] == "dominance_function_unresolved", row
    # With the setter's own row beside it, the setter resolves, and only its own flow is kept.
    (row,) = _ask(
        tmp_path / "second",
        monkeypatch,
        {"enc.ts": TS_ENCLOSED},
        [("enc.ts", 10)],
        taint=taint,
        dominance=[*head, _method("enc.ts", "value1", 4, 13), _method("enc.ts", "value1", 9, 11)],
    )
    assert row["provenance.joern.ok"] is True, row
    (flow,) = row["feature.joern.flows"]
    assert "file enc.ts line 10 method value1" in flow


def test_of_two_numbered_rows_that_start_on_the_subject_the_innermost_is_its_own(tmp_path, monkeypatch):
    # `value2` starts on the setter's line and runs past it (a function written there that holds the class's
    # rest); `value1` starts and ends with the setter. Listed first or not, the outer row is not the setter's.
    context = [*_ACCESSORS_CONTEXT[:4], _method("acc.ts", "value2", 8, 11), _method("acc.ts", "value1", 8, 10)]
    (row,), engine = _recorded(tmp_path, monkeypatch, {"acc.ts": TS_ACCESSORS}, [("acc.ts", 9)], _ACCESSORS_TAINT, context)
    assert row["provenance.joern.ok"] is True, row
    assert _sent(engine, "taint.sc") == ["function=value1"]


# As the image reports TS_DECORATED_ACCESSORS: each accessor starts at its decorator, the setter `value1` 10-13.
_DECORATED_ACCESSORS_CONTEXT = [
    {"kind": "context_summary"},
    _method("store.ts", ":program", 1, 15),
    _method("store.ts", "<init>", 4, 14),
    _method("store.ts", "value", 6, 9),
    _method("store.ts", "value1", 10, 13),
]


def test_a_decorated_setter_resolves_by_its_numbered_row_that_starts_at_its_decorator(tmp_path, monkeypatch):
    # The instrument: the setter is asked as `value` 11-13, its decorator on line 10.
    assert _subject(tmp_path, TS_DECORATED_ACCESSORS, "store.ts", 12) == ("value", 11, 13, 10)
    taint = _taint_answer(_flow_at("store.ts", 8, "value"), _flow_at("store.ts", 12, "value1"))
    (decorator, body), engine = _recorded(
        tmp_path,
        monkeypatch,
        {"store.ts": TS_DECORATED_ACCESSORS},
        [("store.ts", 10), ("store.ts", 12)],
        taint,
        _DECORATED_ACCESSORS_CONTEXT,
    )
    for row in (decorator, body):
        assert row["provenance.joern.ok"] is True, row
        (flow,) = row["feature.joern.flows"]
        assert "file store.ts line 12 method value1" in flow
    assert _sent(engine, "taint.sc") == ["function=value1", "function=value1"]


def test_a_setter_stored_as_not_found_before_task_2_8_is_never_served(tmp_path, monkeypatch):
    # Version 2 resolved a named subject by its exact name only, so the setter read "function not found in graph",
    # and that failure is deterministic: it was stored. The producer version is a key part; so is the digest of every
    # module of the package (`modules`), which the change of `engine_answers` alters by itself outside this test.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, text=TS_ACCESSORS, name="acc.ts")
    store = FileStore(tmp_path / "store")
    census = {**_CENSUS, "file_names": ["acc.ts"]}
    real = engine_answers._resolved

    def exact_only(asked, rows):
        return real(asked, [row for row in rows if not engine_answers._numbered(str(row.get("function", "")), asked.name)])

    with monkeypatch.context() as earlier:
        earlier.setattr(shared, "JOERN_VERSION", "2")
        earlier.setattr(engine_answers, "_resolved", exact_only)
        engine = _CountingAnswers(census=census, taint=_ACCESSORS_TAINT, dominance=_ACCESSORS_CONTEXT)
        (old,) = _run(monkeypatch, store, root, change, [("acc.ts", 9)], engine)
    assert old["provenance.joern.cache"] == "stored", old
    assert old["feature.joern.flows"] == "function not found in graph"
    engine = _CountingAnswers(census=census, taint=_ACCESSORS_TAINT, dominance=_ACCESSORS_CONTEXT)
    (new,) = _run(monkeypatch, store, root, change, [("acc.ts", 9)], engine)
    assert engine.invocations > 0 and new["provenance.joern.cache"] == "stored", new
    assert new["provenance.joern.cache_key"] != old["provenance.joern.cache_key"]
    assert new["provenance.joern.ok"] is True, new
    (flow,) = new["feature.joern.flows"]
    assert "file acc.ts line 9 method value1" in flow


# As the image reports JS_INNER_SAME_NAME and TS_OBJECT_SAME_NAME (review of task 2.8, 2026-12-06): the row of the
# function or literal method written inside the setter has the setter's source name and lies on its lines.
_INNER_SAME_NAME = {
    "inner-function-js": (
        "inner.js",
        JS_INNER_SAME_NAME,
        ("value", 7, 10, 7),
        9,
        5,
        [_method("inner.js", ":program", 1, 14), _method("inner.js", "<init>", 3, 11), _method("inner.js", "value", 4, 6)],
        _method("inner.js", "value", 8, 8),
        _method("inner.js", "value1", 7, 10),
    ),
    "literal-method-ts": (
        "literal.ts",
        TS_OBJECT_SAME_NAME,
        ("value", 8, 11, 8),
        10,
        6,
        [_method("literal.ts", ":program", 1, 13), _method("literal.ts", "<init>", 4, 12), _method("literal.ts", "value", 5, 7)],
        _method("literal.ts", "value", 9, 9),
        _method("literal.ts", "value1", 8, 11),
    ),
}


@pytest.mark.parametrize("inner_first", [True, False], ids=["inner-listed-first", "inner-listed-last"])
@pytest.mark.parametrize("case", list(_INNER_SAME_NAME))
def test_a_method_of_the_setters_name_written_inside_it_never_takes_its_place(tmp_path, monkeypatch, case, inner_first):
    path, text, subject, line, getter_line, head, inner, own = _INNER_SAME_NAME[case]
    # The instrument: the source names the setter `value` and places it as the image does.
    assert _subject(tmp_path, text, path, line) == subject
    # Like `taint.sc`, the engine answers only about methods of the name it is sent: asked as `value`, it holds the
    # getter's flow alone, which lies outside the setter, and the row would read a clean "no source-to-sink path".
    taint = _taint_answer(_flow_at(path, getter_line, "value"), _flow_at(path, line, "value1"))
    rows = [inner, own] if inner_first else [own, inner]
    (row,), engine = _recorded(
        tmp_path, monkeypatch, {path: text}, [(path, line)], taint, [{"kind": "context_summary"}, *head, *rows], _ByName
    )
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.bytes_read"] > 0, row
    assert _sent(engine, "taint.sc") == ["function=value1"]
    (flow,) = row["feature.joern.flows"]
    assert f"file {path} line {line} method value1" in flow


@pytest.mark.parametrize(
    "inside",
    [_method("acc.ts", "value1", 9, 10), _method("acc.ts", "value", 9, 10)],
    ids=["numbered", "exact"],
)
def test_a_row_that_starts_inside_the_subject_after_its_first_line_never_resolves_it(tmp_path, monkeypatch, inside):
    # The setter is `value` 8-10. A row of its name or numbered name that starts on line 9 and ends with it is a
    # function written inside it whose end the engine put on the setter's last line, not the setter's own row.
    context = [*_ACCESSORS_CONTEXT[:4], inside]
    (row,) = _ask(tmp_path, monkeypatch, {"acc.ts": TS_ACCESSORS}, [("acc.ts", 9)], taint=_ACCESSORS_TAINT, dominance=context)
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"
    assert row["feature.joern.flows"] == "function not found in graph"


@pytest.mark.parametrize("case", list(_INNER_SAME_NAME))
def test_without_the_setters_own_row_a_method_of_its_name_inside_it_never_resolves_it(tmp_path, monkeypatch, case):
    # The fallback by the exact name alone (a row that overlaps the subject but does not start on it) takes only a
    # row that holds the subject's first line. The inner row starts after it: with the setter's own row missing, the
    # subject is not in the graph, never a clean "no source-to-sink path" about the inner method.
    path, text, _subject_span, line, getter_line, head, inner, _own = _INNER_SAME_NAME[case]
    taint = _taint_answer(_flow_at(path, getter_line, "value"), _flow_at(path, line, "value1"))
    (row,), engine = _recorded(
        tmp_path, monkeypatch, {path: text}, [(path, line)], taint, [{"kind": "context_summary"}, *head, inner], _ByName
    )
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"
    assert row["feature.joern.flows"] == "function not found in graph"
    assert _sent(engine, "taint.sc") == []


@pytest.mark.parametrize(
    "rows",
    [
        # A row that starts before the subject and holds it (as the fixtures' bare names give 1-99).
        [_method("acc.ts", "value", 1, 99)],
        # A row that starts on the subject's first line and ends before its source end.
        [_method("acc.ts", "value", 8, 9)],
    ],
    ids=["holds-the-subject", "ends-early"],
)
def test_an_exact_name_row_holding_the_subjects_first_line_still_resolves_it_by_name(tmp_path, monkeypatch, rows):
    # The earlier rule, kept as the fallback when no row starts on the subject and ends with it: the exact name on a
    # row that holds the subject's first line. The name sent is the name as asked.
    context = [{"kind": "context_summary"}, _method("acc.ts", ":program", 1, 12), *rows]
    (row,), engine = _recorded(tmp_path, monkeypatch, {"acc.ts": TS_ACCESSORS}, [("acc.ts", 9)], _ACCESSORS_TAINT, context)
    assert row["provenance.joern.ok"] is True, row
    assert _sent(engine, "taint.sc") == ["function=value"]


# As the image reports PY_INNER_FUNCTION (2026-12-06): the outer `value` 5-8, and the inner `value` 6-8, which ends
# where the outer one does although its source span is 6-7.
_PY_OUTER = _method("inner.py", "value", 5, 8)
_PY_INNER = _method("inner.py", "value", 6, 8)


@pytest.mark.parametrize("rows", [[_PY_OUTER, _PY_INNER], [_PY_INNER, _PY_OUTER]], ids=["outer-first", "inner-first"])
def test_a_python_function_resolves_by_its_own_row_beside_an_inner_function_of_its_name(tmp_path, monkeypatch, rows):
    # The instrument: line 8 is the outer function's (5-8); line 7 is the inner one's (6-7).
    assert _subject(tmp_path, PY_INNER_FUNCTION, "inner.py", 8) == ("value", 5, 8, 5)
    assert _subject(tmp_path, PY_INNER_FUNCTION, "inner.py", 7) == ("value", 6, 7, 6)
    taint = _taint_answer(_flow_at("inner.py", 8, "value"))
    context = [{"kind": "context_summary"}, _method("inner.py", "<module>", 1, 8), *rows]
    (outer, inner), engine = _recorded(
        tmp_path, monkeypatch, {"inner.py": PY_INNER_FUNCTION}, [("inner.py", 8), ("inner.py", 7)], taint, context
    )
    assert outer["provenance.joern.ok"] is True and inner["provenance.joern.ok"] is True, (outer, inner)
    (flow,) = outer["feature.joern.flows"]
    assert "file inner.py line 8 method value" in flow
    assert inner["feature.joern.flows"] == "no source-to-sink path"
    assert _sent(engine, "taint.sc") == ["function=value", "function=value"]


def test_a_python_function_whose_own_row_is_absent_is_never_resolved_by_an_inner_function_of_its_name(tmp_path, monkeypatch):
    # The inner row starts after the outer function's first line and ends with it, so the earlier rule (the exact
    # name on a row that overlaps the span) took it for the outer function. Its own row absent, the outer function is
    # not in the graph: "function not found in graph", never a clean answer read off the inner function's row.
    taint = _taint_answer(_flow_at("inner.py", 8, "value"))
    context = [{"kind": "context_summary"}, _method("inner.py", "<module>", 1, 8), _PY_INNER]
    (row,) = _ask(tmp_path, monkeypatch, {"inner.py": PY_INNER_FUNCTION}, [("inner.py", 8)], taint=taint, dominance=context)
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"
    assert row["feature.joern.flows"] == "function not found in graph"


class _Containing(_Recording):
    """A recording engine whose taint answer is chosen as `taint.sc` chooses it (`labeledMethods`, `nestedInLabeled`).

    Sent a name, the script asks about every method of that exact name and every method whose lines lie inside the
    lines of one of them (equal lines count). A flow is kept when the method its sink is in, the row of its
    `sinkMethod` that holds its `sinkLine` among the dominance answer's context rows, is one of those. An empty name
    keeps every flow; the inventory rows and the closing marker are always kept.
    """

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if not any(part.endswith("taint.sc") for part in parts):
            return super().__call__(command, **kwargs)
        sent = next(part for part in parts if part.startswith("function=")).removeprefix("function=")
        methods = [row for row in self.dominance if row.get("kind") == "context_method"]
        labeled = [row for row in methods if row["function"] == sent]

        def asked_about(method):
            return method["function"] == sent or any(
                outer["startLine"] <= method["startLine"] and method["endLine"] <= outer["endLine"] for outer in labeled
            )

        def kept(flow):
            line = int(flow["sinkLine"])
            homes = [row for row in methods if row["function"] == flow["sinkMethod"] and row["startLine"] <= line <= row["endLine"]]
            return any(asked_about(home) for home in homes)

        self.commands.append(parts)
        self.queries.append("taint")
        return self._fenced(command, [row for row in self.taint if "kind" in row or not sent or kept(row)])


# Measured in the image (review 2 of task 2.8, 2026-12-06): a function of the name written inside a function on its
# one line. The source names the second `dup` 7-7; Joern gives `dup` 3-5, the inner function `dup` 7-7 and the outer
# one `dup1` 7-7, so the inner and the outer row tie on both lines.
JS_DUP_ONE_LINE = """const fs = require("fs");

function dup(req) {
  return fs.readFileSync("/d1/" + req.query.d1, "utf8");
}

function dup(req) { function dup() { return 1; } return fs.readFileSync("/d2/" + req.query.d2, "utf8") + dup(); }

module.exports = { dup };
"""

_DUP_INNER = _method("d1.js", "dup", 7, 7)
_DUP_OWN = _method("d1.js", "dup1", 7, 7)


@pytest.mark.parametrize("rows", [[_DUP_INNER, _DUP_OWN], [_DUP_OWN, _DUP_INNER]], ids=["inner-listed-first", "own-listed-first"])
def test_on_a_full_tie_the_exact_name_is_sent_and_the_flow_of_the_lines_comes_back(tmp_path, monkeypatch, rows):
    # The instrument: the source names the second function `dup` 7-7, the first `dup` 3-5.
    assert _subject(tmp_path, JS_DUP_ONE_LINE, "d1.js", 7) == ("dup", 7, 7, 7)
    assert _subject(tmp_path, JS_DUP_ONE_LINE, "d1.js", 4) == ("dup", 3, 5, 3)
    context = [{"kind": "context_summary"}, _method("d1.js", "dup", 3, 5), _method("d1.js", ":program", 1, 10), *rows]
    taint = _taint_answer(_flow_at("d1.js", 4, "dup"), _flow_at("d1.js", 7, "dup1"))
    (second, first), engine = _recorded(
        tmp_path, monkeypatch, {"d1.js": JS_DUP_ONE_LINE}, [("d1.js", 7), ("d1.js", 4)], taint, context, _Containing
    )
    for row in (second, first):
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.bytes_read"] > 0, row
    # Both rows of the second function start and end on line 7: the exact name is taken, whichever is listed first.
    # `taint.sc` asked about `dup` also answers about `dup1`, whose lines lie inside those of the inner `dup` (equal
    # lines count), so the outer function's own flow comes back, as it did in the image.
    assert _sent(engine, "taint.sc") == ["function=dup", "function=dup"]
    (flow,) = second["feature.joern.flows"]
    assert "file d1.js line 7 method dup1" in flow
    (flow,) = first["feature.joern.flows"]
    assert "file d1.js line 4 method dup" in flow


# Measured in the image (review 2 of task 2.8, 2026-12-06): a decorated setter holding an object literal with a method
# of its name. Joern starts the setter's row at its decorator (line 10) and the literal's method on the setter's first
# line, and ends both on the setter's last line. The source ranges name the setter anonymous today (`''` 11-11 and
# 11-13, head 10), so the tests ask it by name, the case `_resolved` must still get right.
TS_DECORATED_ONE_LINE = """import * as fs from "fs";
declare const req: any;

export class Store {
  c = "";
  @Get()
  get value(): string {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  @Dec()
""" + (
    '  set value(v: string) { const o = { value(): number { return 1; } }; this.c = fs.readFileSync("/s/" + req.query.s, "utf8")'
    " + v + o.value(); }\n}\n"
)

TS_DECORATED_LITERAL = """import * as fs from "fs";
declare const req: any;

export class Store {
  c = "";
  @Get()
  get value(): string {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  @Dec()
  set value(v: string) { this.c = fs.readFileSync("/s/" + req.query.s, "utf8") + v; const o = { value(): number {
    return 1;
  } }; }
}
"""

_DECORATED_SAME_NAME = {
    "old.ts": (TS_DECORATED_ONE_LINE, ("", 11, 11, 10), 13, _method("old.ts", "value", 11, 11), _method("old.ts", "value1", 10, 11)),
    "oldm.ts": (TS_DECORATED_LITERAL, ("", 11, 13, 10), 15, _method("oldm.ts", "value", 11, 13), _method("oldm.ts", "value1", 10, 13)),
}


@pytest.mark.parametrize("inner_first", [True, False], ids=["inner-listed-first", "own-listed-first"])
@pytest.mark.parametrize("path", list(_DECORATED_SAME_NAME))
def test_a_decorated_setter_asked_by_name_resolves_by_its_own_row_from_its_decorator(tmp_path, monkeypatch, path, inner_first):
    text, subject, last, inner, own = _DECORATED_SAME_NAME[path]
    # The instrument: the source ranges give the setter's span and decorator, and no name.
    assert _subject(tmp_path, text, path, 11) == subject
    real = asked_subject._asked
    monkeypatch.setattr(asked_subject, "_asked", lambda *args: dataclasses.replace(real(*args), name="value"))
    context = [
        {"kind": "context_summary"},
        _method(path, ":program", 1, last),
        _method(path, "<init>", 4, last - 1),
        _method(path, "value", 6, 9),
        *([inner, own] if inner_first else [own, inner]),
    ]
    taint = _taint_answer(_flow_at(path, 8, "value"), _flow_at(path, 11, "value1"))
    (row,), engine = _recorded(tmp_path, monkeypatch, {path: text}, [(path, 11)], taint, context, _Containing)
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.bytes_read"] > 0, row
    # Both rows end on the setter's last line; the setter's own row starts at its decorator, before the literal's
    # method. Sent `value`, `taint.sc` would answer about the getter and the literal's method alone, and the setter
    # would read a clean "no source-to-sink path".
    assert _sent(engine, "dominance.sc") == ["function=value"]
    assert _sent(engine, "taint.sc") == ["function=value1"]
    (flow,) = row["feature.joern.flows"]
    assert f"file {path} line 11 method value1" in flow

"""The asked subject: decorator lines, module-level lines, and which subjects share a key."""

import hashlib

import pytest
from hunt_annotations_fixtures import (
    _CENSUS,
    _DECORATOR_LINE,
    _DOMINANCE_ROWS,
    _FLOW,
    _IMAGE_DIGEST,
    _INVENTORY,
    PY_DECORATED,
    PY_MODULE,
    TS_DUP,
    TWO_HANDLERS,
    _ask,
    _cached_tree,
    _Counting,
    _CountingAnswers,
    _decorator_change,
    _features,
    _flow_at,
    _method,
    _run,
    _stub_frontends,
    _stub_python_frontends,
    _taint_answer,
    repository,
)

from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, asked_subject, cache_key, engine_edge
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

PY_DECORATORS = """import functools


def outer(request):
    @functools.wraps(request)
    def inner():
        return 1
    return inner


class Views:
    @staticmethod
    # a note between two decorators
    @permission_required(
        "files.read",
    )
    def read(request):
        return request


@app.route("/x")
def plain():
    return 2


value = 3
"""


TS_DECORATED = """import { Controller, Get, UseGuards } from "@nestjs/common";

@Controller("files")
export class FilesController {
  @Get(":name")
  @UseGuards(
    AuthGuard,
  )
  read(@Param("name") name: string): string {
    return fs.readFileSync("/var/files/" + name, "utf8");
  }
}
"""


@pytest.mark.parametrize(
    ("text", "name", "line", "subject"),
    [
        # Two decorators, the changed one second: both belong to `download` (12-14), whose text starts at line 10.
        (PY_DECORATED, "app.py", 10, ("download", 12, 14, 10)),
        (PY_DECORATED, "app.py", 11, ("download", 12, 14, 10)),
        (PY_DECORATED, "app.py", 13, ("download", 12, 14, 10)),
        # A line outside every function and every decorator keeps the module-level rule.
        (PY_DECORATED, "app.py", 7, ("", None, None, None)),
        # A decorator of a nested function belongs to it, not to the function holding it.
        (PY_DECORATORS, "views.py", 5, ("inner", 6, 7, 5)),
        (PY_DECORATORS, "views.py", 4, ("outer", 4, 8, 4)),
        # A method's decorators, a comment between them, and a decorator written over three lines.
        (PY_DECORATORS, "views.py", 12, ("read", 17, 18, 12)),
        (PY_DECORATORS, "views.py", 13, ("read", 17, 18, 12)),
        (PY_DECORATORS, "views.py", 15, ("read", 17, 18, 12)),
        (PY_DECORATORS, "views.py", 16, ("read", 17, 18, 12)),
        (PY_DECORATORS, "views.py", 11, ("", None, None, None)),
        (PY_DECORATORS, "views.py", 21, ("plain", 22, 23, 21)),
        (PY_DECORATORS, "views.py", 26, ("", None, None, None)),
        # A TypeScript method is an anonymous span: the name sent is empty, the span is the method's.
        (TS_DECORATED, "files.ts", 5, ("", 9, 11, 5)),
        (TS_DECORATED, "files.ts", 7, ("", 9, 11, 5)),
        (TS_DECORATED, "files.ts", 10, ("", 9, 11, 5)),
        # A class decorator decorates no function: module level.
        (TS_DECORATED, "files.ts", 3, ("", None, None, None)),
    ],
    ids=[
        "py-first-decorator",
        "py-changed-decorator",
        "py-body",
        "py-module-line",
        "py-nested-decorator",
        "py-outer-def",
        "py-method-decorator",
        "py-comment-between-decorators",
        "py-multiline-decorator-argument",
        "py-multiline-decorator-close",
        "py-class-line",
        "py-route-decorator",
        "py-module-value",
        "ts-method-decorator",
        "ts-multiline-decorator-argument",
        "ts-method-body",
        "ts-class-decorator",
    ],
)
def test_a_decorator_line_is_asked_as_the_function_it_decorates(tmp_path, text, name, line, subject):
    root, change = repository(tmp_path, text, name=name)
    ctx = Context(root, change)
    asked = asked_subject._asked(name, line, ctx)
    assert (asked.name, asked.start, asked.end) == subject[:3]
    # Where the subject's text starts: its first decorator, or its own first line when it has none.
    assert asked.head == subject[3]
    # The decorators are a question's anchor, not rows of the module: the file's spans are unchanged by them.
    assert asked.spans == tuple((span.start, span.end) for span in ctx.ranges(name) if span.kind in ("function", "anonymous"))


def test_a_changed_decorator_line_receives_its_functions_flow_and_dominance_answer(tmp_path, monkeypatch):
    root, change = _decorator_change(tmp_path)
    _stub_python_frontends(root, monkeypatch)
    operation = {**_DOMINANCE_ROWS[0], "operation": 'send_file(os.path.join("/var/files", name))', "opLine": "14", "opMethod": "download"}
    module_call = {**_DOMINANCE_ROWS[1], "operation": "login_required(download)", "opLine": "11", "opMethod": "<module>"}
    context = [{"kind": "context_summary"}, _method("app.py", "<module>", 1, 14), _method("app.py", "download", 12, 14)]
    engine = _CountingAnswers(taint=_taint_answer(_flow_at("app.py", 14, "download")), dominance=[operation, module_call, *context])
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    decorator = JOERN.compute(root, change, "app.py", 11, ctx)
    body = JOERN.compute(root, change, "app.py", 13, ctx)
    # The instrument: one build, both questions asked for each row, and the rows read the file.
    assert engine.builds == 1 and engine.queries == ["dominance", "taint", "dominance", "taint"]
    assert decorator["provenance.joern.ok"] is True, decorator
    assert decorator["provenance.joern.bytes_read"] > 0
    flows, answers = decorator["feature.joern.flows"], decorator["feature.joern.dominance"]
    assert isinstance(flows, list) and len(flows) == 1, flows
    assert isinstance(answers, list) and len(answers) == 1, answers
    ((flow,), (answer,)) = flows, answers
    assert "file app.py line 14 method download" in flow
    assert "operation send_file(" in answer and "file app.py line 14 method download" in answer
    # The module's own row at the decorator line is not the function's answer.
    assert "login_required(download)" not in answer
    # Both questions were asked about the function, by its name.
    asked = [command for command in engine.commands if any(part.endswith(("taint.sc", "dominance.sc")) for part in command)]
    assert len(asked) == 4 and all("function=download" in command for command in asked), asked
    # A decorator line and a body line of one function are one subject: one answer.
    assert _features(decorator) == _features(body)


def test_a_decorator_line_and_a_body_line_share_one_key_and_the_decorators_are_in_its_content(tmp_path, monkeypatch):
    root, change = _decorator_change(tmp_path)
    ctx = Context(root, change)
    identity = ("example.invalid/fixture/app", change["head"])
    decorator = cache_key._joern_key_parts("app.py", 11, ctx, "cd" * 32, identity)
    body = cache_key._joern_key_parts("app.py", 13, ctx, "cd" * 32, identity)
    assert decorator == body
    assert decorator["subject"] == {"name": "download", "start": 12, "end": 14, "spans": [[12, 14]]}
    # The subject's content is the function with its decorators: lines 10 to 14.
    lines = PY_DECORATED.splitlines()
    assert decorator["content"] == hashlib.sha256("\n".join(lines[9:14]).encode("utf-8")).hexdigest()
    # The same function under another decorator is other content, at the same span.
    other = tmp_path / "other"
    other.mkdir()
    other_root, other_change = repository(other, PY_DECORATED.replace(_DECORATOR_LINE, "@public_route\n"), name="app.py")
    other_ctx = Context(other_root, other_change)
    other_asked = asked_subject._asked("app.py", 11, other_ctx)
    assert (other_asked.name, other_asked.start, other_asked.end) == ("download", 12, 14)
    assert cache_key._subject_digest(other_asked, other_ctx.read("app.py")) != decorator["content"]


# Joern starts a decorated TypeScript method or accessor at its first decorator, where the source span starts at the
# method's name. Measured in the shipped image on 2026-12-06: `read` of TS_DECORATED is `startLine` 5 `endLine` 11,
# and the arrow written inside a decorator's arguments is a method of its own (`<lambda>N`) on its own lines. A field
# that holds a function, and a Python function, start at the function itself (`<lambda>0` 17-19, `download` at the
# `def`), so their spans already resolve.
_TS_DECORATED_CONTEXT = [
    {"kind": "context_summary"},
    _method("files.ts", ":program", 1, 13, "guard"),
    _method("files.ts", "<init>", 3, 12, "guard"),
]


TS_DECORATOR_ARROW = """import { Controller, Get, UseGuards } from "@nestjs/common";

@Controller("files")
export class FilesController {
  @Get(":name")
  @UseGuards(
    (req: any) => req.user !== undefined,
  )
  read(@Param("name") name: string): string {
    return fs.readFileSync("/var/files/" + name, "utf8");
  }
}
"""


def _ts_subject(tmp_path, text):
    """The asked subject of the decorator line 5 and of the body line 10 of a decorated method in `files.ts`."""
    where = tmp_path / "asked"
    where.mkdir()
    root, change = repository(where, text, name="files.ts")
    ctx = Context(root, change)
    return [asked_subject._asked("files.ts", line, ctx) for line in (5, 10)]


def test_a_decorated_typescript_method_resolves_where_the_engine_starts_it_at_its_decorator(tmp_path, monkeypatch):
    # The instrument: both lines ask the method (lines 9-11, its decorators from line 5), by an empty name.
    for asked in _ts_subject(tmp_path, TS_DECORATED):
        assert (asked.name, asked.start, asked.end, asked.head) == ("", 9, 11, 5)
    operation = {
        **_DOMINANCE_ROWS[0],
        "operation": 'fs.readFileSync("/var/files/" + name, "utf8")',
        "opFile": "files.ts",
        "opLine": "10",
        "opMethod": "read",
    }
    context = [*_TS_DECORATED_CONTEXT, _method("files.ts", "read", 5, 11)]
    decorator, body = _ask(
        tmp_path,
        monkeypatch,
        {"files.ts": TS_DECORATED},
        [("files.ts", 5), ("files.ts", 10)],
        taint=_taint_answer(_flow_at("files.ts", 10, "read")),
        dominance=[operation, *context],
    )
    for row in (decorator, body):
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.bytes_read"] > 0, row
    (flow,) = decorator["feature.joern.flows"]
    assert "file files.ts line 10 method read" in flow
    (answer,) = decorator["feature.joern.dominance"]
    assert "operation fs.readFileSync(" in answer and "file files.ts line 10 method read" in answer
    # A decorator line and a body line of one method are one subject: one answer.
    assert _features(decorator) == _features(body)


def test_an_arrow_inside_the_decorator_arguments_does_not_resolve_the_method(tmp_path, monkeypatch):
    # The instrument: the arrow on line 7 lies inside the decorators of `read`, so both lines ask the method.
    for asked in _ts_subject(tmp_path, TS_DECORATOR_ARROW):
        assert (asked.name, asked.start, asked.end, asked.head) == ("", 9, 11, 5)
    # The engine's account holds the arrow (it starts among the decorators and ends before the method does) and the
    # class around the method, but not the method: a row's own lines are checked against the asked span (task 2.2).
    context = [*_TS_DECORATED_CONTEXT, _method("files.ts", "<lambda>0", 7, 7)]
    rows = _ask(
        tmp_path,
        monkeypatch,
        {"files.ts": TS_DECORATOR_ARROW},
        [("files.ts", 5), ("files.ts", 10)],
        taint=_taint_answer(_flow_at("files.ts", 10, "read")),
        dominance=context,
    )
    for row in rows:
        assert row["provenance.joern.ok"] is False, row
        assert row["provenance.joern.reason"] == "dominance_function_unresolved"
        assert row["feature.joern.flows"] == "function not found in graph"
        assert row["feature.joern.dominance"] == "function not found in graph"


def test_two_subjects_in_one_file_never_share_a_key(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=TWO_HANDLERS)
    store = FileStore(tmp_path / "store")
    asks = [("app.py", 1), ("app.py", 6)]
    # The sink of `download` in TWO_HANDLERS is line 3; `remove` (lines 6-8) holds none of it.
    download, remove = _run(monkeypatch, store, root, change, asks, _Counting(taint=[{**_FLOW, "sinkLine": "3"}]))
    assert isinstance(download["feature.joern.flows"], list) and download["feature.joern.flows"]
    assert remove["feature.joern.flows"] == "no source-to-sink path"
    assert download["provenance.joern.cache_key"] != remove["provenance.joern.cache_key"]
    engine = _Counting(taint=[{**_FLOW, "sinkLine": "3"}])
    download_again, remove_again = _run(monkeypatch, store, root, change, asks, engine)
    assert engine.invocations == 0
    assert _features(download_again) == _features(download)
    assert _features(remove_again) == _features(remove)


PY_TWINS = """import os


class A:
    def get(self, request):
        return open(request.args.get("name")).read()


class B:
    def get(self, request):
        return open(request.args.get("name")).read()
"""


def test_two_methods_of_one_name_and_one_body_get_their_own_keys(tmp_path, monkeypatch):
    # `A.get` and `B.get` share the file, the name and every character of their source: only the span differs.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=PY_TWINS, name="views.py")
    store = FileStore(tmp_path / "store")
    flow = {**_FLOW, "sinkFile": "views.py", "sinkLine": "11", "sinkMethod": "get"}
    context = [{"kind": "context_summary"}, _method("views.py", "get", 5, 6), _method("views.py", "get", 10, 11)]
    engine = _CountingAnswers(census={**_CENSUS, "file_names": ["views.py"]}, taint=[flow, _INVENTORY], dominance=context)
    first, second = _run(monkeypatch, store, root, change, [("views.py", 6), ("views.py", 11)], engine)
    assert first["provenance.joern.cache"] == "stored" and second["provenance.joern.cache"] == "stored", (first, second)
    assert first["provenance.joern.cache_key"] != second["provenance.joern.cache_key"]
    assert first["feature.joern.flows"] == "no source-to-sink path"
    assert isinstance(second["feature.joern.flows"], list) and second["feature.joern.flows"]


def test_anonymous_spans_and_same_named_methods_get_their_own_keys(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, text=TS_DUP, name="dup.ts")
    store = FileStore(tmp_path / "store")
    census = {**_CENSUS, "file_names": ["dup.ts"]}
    engine = _CountingAnswers(
        census=census, taint=[_INVENTORY], dominance=[{"kind": "context_summary"}, _method("dup.ts", ":program", 1, 23)]
    )
    # Module level, `A.read`, `B.read` (the same name), the arrow `ping`, the function expression `exports.z`.
    rows = _run(monkeypatch, store, root, change, [("dup.ts", 1), ("dup.ts", 5), ("dup.ts", 11), ("dup.ts", 17), ("dup.ts", 21)], engine)
    keys = [row["provenance.joern.cache_key"] for row in rows]
    assert all(keys), rows
    assert len(set(keys)) == len(keys)


def test_two_module_level_locations_of_one_file_are_one_subject(tmp_path, monkeypatch):
    # Both lines lie outside every function of PY_MODULE: the asked subject, and so the answer, is the same.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=PY_MODULE, name="mod.py")
    store = FileStore(tmp_path / "store")
    context = [{"kind": "context_summary"}, _method("mod.py", "<module>", 1, 9), _method("mod.py", "f", 7, 9)]
    engine = _CountingAnswers(
        census={**_CENSUS, "file_names": ["mod.py"]}, taint=_taint_answer(_flow_at("mod.py", 4, "<module>")), dominance=context
    )
    first, second = _run(monkeypatch, store, root, change, [("mod.py", 3), ("mod.py", 4)], engine)
    assert first["provenance.joern.cache"] == "stored", first
    assert second["provenance.joern.cache"] == "hit"
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(second) == _features(first)


def test_a_hit_after_a_miss_in_one_change_does_not_borrow_the_engine_record(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=TWO_HANDLERS)
    store = FileStore(tmp_path / "store")
    _run(monkeypatch, store, root, change, [("app.py", 1)], _Counting(taint=[{**_FLOW, "sinkLine": "3"}]))
    engine = _Counting(taint=[{**_FLOW, "sinkLine": "3"}])
    remove, download = _run(monkeypatch, store, root, change, [("app.py", 6), ("app.py", 1)], engine)
    assert engine.invocations > 0 and remove["provenance.joern.cache"] == "stored"
    assert remove["provenance.joern.exit_status"] == 0
    assert download["provenance.joern.cache"] == "hit"
    assert download["provenance.joern.exit_status"] is None
    assert download["provenance.joern.startup_seconds"] == 0.0
    assert download["provenance.joern.query_seconds"] == 0.0

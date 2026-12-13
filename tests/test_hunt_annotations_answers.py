"""The engine's answers: a row counts only if its own file and line lie in the asked span."""

import dataclasses

import pytest
from hunt_annotations_fixtures import (
    _DOMINANCE_ROWS,
    _FLOW,
    _INVENTORY,
    PY_APP,
    PY_MODULE,
    PY_VIEWS,
    TS_CLEAN_MAIN,
    TS_DUP,
    TS_VULN_MAIN,
    _Answering,
    _ask,
    _dominance_context,
    _flow_at,
    _joern_row,
    _method,
    _ScriptedEngine,
    _SequencedEngine,
    _stub_frontends,
    _taint_answer,
)

from openultrasast.hunt.annotations import engine_session, shared


@pytest.fixture(autouse=True)
def _current_python_route(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)


@pytest.mark.parametrize(
    ("taint", "dominance", "reason"),
    [
        ({"oops": 1}, [*_DOMINANCE_ROWS, *_dominance_context(["download"])], "taint_answer_not_a_list"),
        ([_FLOW, _INVENTORY], {"oops": 1}, "dominance_answer_not_a_list"),
        # The flow mode always closes with the inventory marker; an answer without it was cut short.
        ([_FLOW], [*_DOMINANCE_ROWS, *_dominance_context(["download"])], "taint_inventory_missing"),
        # A dominance answer without its context rows cannot say whether the function was there.
        ([_FLOW, _INVENTORY], _DOMINANCE_ROWS, "dominance_context_missing"),
        # The graph holds the file's methods, and the asked one is not among them.
        ([_INVENTORY], [_DOMINANCE_ROWS[1], *_dominance_context(["sibling", "other"])], "dominance_function_unresolved"),
        # The graph holds no method of the asked file at all.
        ([_INVENTORY], _dominance_context([]), "dominance_scope_empty"),
    ],
    ids=["taint-dict", "dominance-dict", "taint-inventory-missing", "dominance-context-missing", "function-unresolved", "scope-empty"],
)
def test_an_unreadable_answer_is_a_failure_not_a_clean_result(tmp_path, monkeypatch, taint, dominance, reason):
    engine = _SequencedEngine(taint_answers=[taint], dominance_answers=[dominance])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == reason
    statement = shared._cause_statement(reason)
    assert statement != "no source-to-sink path"
    assert row["feature.joern.flows"] == statement
    assert row["feature.joern.dominance"] == statement


def test_a_resolved_function_with_an_empty_answer_is_no_path(tmp_path, monkeypatch):
    engine = _SequencedEngine(taint_answers=[[_INVENTORY]], dominance_answers=[_dominance_context(["download"])])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert row["provenance.joern.ok"] is True
    assert row["feature.joern.flows"] == "no source-to-sink path"
    assert row["feature.joern.dominance"] == []


class _RecordingCommands(_ScriptedEngine):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append([str(part) for part in command])
        return super().__call__(command, **kwargs)


def test_the_dominance_question_asks_for_its_context_rows(tmp_path, monkeypatch):
    engine = _RecordingCommands(taint=[_FLOW])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert row["provenance.joern.ok"] is True
    (dominance,) = [command for command in engine.commands if any(part.endswith("dominance.sc") for part in command)]
    assert "--param" in dominance and "contextEvidence=true" in dominance


TS_CLEAN_ARROW = """export const main = (req: any, res: any): void => {
  res.send("x");
};
"""


_TWIN_CONTEXT = [
    {"kind": "context_summary"},
    _method("packages/x/src/index.ts", ":program", 1, 7),
    _method("packages/x/src/index.ts", "main", 3, 6),
    _method("src/index.ts", "main", 1, 3),
    _method("src/index.ts", ":program", 1, 4),
]


_TWIN_TAINT = _taint_answer(_flow_at("packages/x/src/index.ts", 5, "main"))


def test_a_twin_files_flow_is_not_the_asked_functions(tmp_path, monkeypatch):
    files = {"src/index.ts": TS_CLEAN_MAIN, "packages/x/src/index.ts": TS_VULN_MAIN}
    clean, vulnerable = _ask(
        tmp_path, monkeypatch, files, [("src/index.ts", 2), ("packages/x/src/index.ts", 4)], taint=_TWIN_TAINT, dominance=_TWIN_CONTEXT
    )
    assert clean["provenance.joern.ok"] is True, clean
    assert clean["feature.joern.flows"] == "no source-to-sink path"
    assert vulnerable["provenance.joern.ok"] is True, vulnerable
    (flow,) = vulnerable["feature.joern.flows"]
    assert "file packages/x/src/index.ts line 5" in flow


def test_context_rows_of_a_twin_file_do_not_resolve_the_asked_function(tmp_path, monkeypatch):
    files = {"src/index.ts": TS_CLEAN_MAIN, "packages/x/src/index.ts": TS_VULN_MAIN}
    (row,) = _ask(tmp_path, monkeypatch, files, [("src/index.ts", 2)], taint=_TWIN_TAINT, dominance=_TWIN_CONTEXT[:3])
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"
    assert row["feature.joern.flows"] == "function not found in graph"
    assert row["feature.joern.dominance"] == "function not found in graph"


def test_a_file_wide_question_does_not_take_a_twin_files_flow(tmp_path, monkeypatch):
    # The arrow is an anonymous span, so the name sent is empty and both scripts answer file-wide.
    files = {"src/index.ts": TS_CLEAN_ARROW, "packages/x/src/index.ts": TS_VULN_MAIN}
    (row,) = _ask(tmp_path, monkeypatch, files, [("src/index.ts", 2)], taint=_TWIN_TAINT, dominance=_TWIN_CONTEXT)
    assert row["provenance.joern.ok"] is True, row
    assert row["feature.joern.flows"] == "no source-to-sink path"


_VIEWS_CONTEXT = [
    {"kind": "context_summary"},
    _method("views.py", "<module>", 1, 12),
    _method("views.py", "<body>", 4, 8),
    _method("views.py", "get", 5, 8),
    _method("views.py", "get<metaClassAdapter>", 5, 8),
    _method("views.py", "<body>", 9, 12),
    _method("views.py", "get", 10, 12),
    _method("views.py", "get<metaClassAdapter>", 10, 12),
]


def test_the_same_name_twice_in_one_file_is_told_apart_by_line(tmp_path, monkeypatch):
    clean, vulnerable = _ask(
        tmp_path,
        monkeypatch,
        {"views.py": PY_VIEWS},
        [("views.py", 6), ("views.py", 11)],
        taint=_taint_answer(_flow_at("views.py", 12, "get")),
        dominance=_VIEWS_CONTEXT,
    )
    assert clean["provenance.joern.ok"] is True, clean
    assert clean["feature.joern.flows"] == "no source-to-sink path"
    assert vulnerable["provenance.joern.ok"] is True, vulnerable
    (flow,) = vulnerable["feature.joern.flows"]
    assert "file views.py line 12" in flow


def test_an_engine_end_line_beyond_the_source_span_still_resolves(tmp_path, monkeypatch):
    # pysrc reported `get` as 5-8 where the source span is 5-6: overlap decides, never equality.
    context = [{"kind": "context_summary"}, _method("app.py", "<module>", 1, 9), _method("app.py", "download", 4, 9)]
    (row,) = _ask(
        tmp_path,
        monkeypatch,
        {"app.py": PY_APP},
        [("app.py", 5)],
        taint=_taint_answer(_flow_at("app.py", 6, "download")),
        dominance=context,
    )
    assert row["provenance.joern.ok"] is True, row
    assert isinstance(row["feature.joern.flows"], list) and len(row["feature.joern.flows"]) == 1


_DUP_CONTEXT = [
    {"kind": "context_summary"},
    _method("dup.ts", ":program", 1, 24),
    _method("dup.ts", "<init>", 3, 7),
    _method("dup.ts", "read", 4, 6),
    _method("dup.ts", "<init>", 9, 14),
    _method("dup.ts", "read", 10, 13),
    _method("dup.ts", "ping", 16, 18),
    _method("dup.ts", "z", 20, 23),
]


_DUP_TAINT = _taint_answer(_flow_at("dup.ts", 12, "read"), _flow_at("dup.ts", 22, "z"))


def test_an_anonymous_span_takes_only_the_flows_inside_it(tmp_path, monkeypatch):
    first, arrow, vulnerable, named = _ask(
        tmp_path,
        monkeypatch,
        {"dup.ts": TS_DUP},
        [("dup.ts", 5), ("dup.ts", 17), ("dup.ts", 11), ("dup.ts", 21)],
        taint=_DUP_TAINT,
        dominance=_DUP_CONTEXT,
    )
    for row in (first, arrow):
        assert row["provenance.joern.ok"] is True, row
        assert row["feature.joern.flows"] == "no source-to-sink path"
    (flow,) = vulnerable["feature.joern.flows"]
    assert "file dup.ts line 12" in flow
    (flow,) = named["feature.joern.flows"]
    assert "file dup.ts line 22" in flow


def test_an_operation_rows_method_name_does_not_resolve_the_function(tmp_path, monkeypatch):
    operation = {**_DOMINANCE_ROWS[0], "opLine": "5"}
    context = [{"kind": "context_summary"}, _method("app.py", "sibling", 1, 9)]
    (row,) = _ask(
        tmp_path, monkeypatch, {"app.py": PY_APP}, [("app.py", 5)], taint=_taint_answer(), dominance=[operation, context[0], context[1]]
    )
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"


def _carried(via_file, via_line="5"):
    """An operation another module holds, carried here by the call at `via_file:via_line` (`rowFor` with a via)."""
    return {
        "operation": 'db.execute("SELECT * FROM files")',
        "opLine": "3",
        "opMethod": "download",
        "opFile": "lib/store.py",
        "viaCall": "store.read(name)",
        "viaLine": via_line,
        "viaFile": via_file,
        "dominatingGuards": [],
    }


def test_a_carried_operation_counts_at_its_carrier(tmp_path, monkeypatch):
    files = {"app.py": PY_APP, "lib/store.py": "def read(name):\n    pass\n    return db.execute(name)\n", "other.py": "x = 1\n"}
    context = [
        {"kind": "context_summary"},
        _method("app.py", "download", 4, 6, "operation"),
        _method("lib/store.py", "read", 1, 3, "carried_operation"),
    ]
    (row,) = _ask(
        tmp_path, monkeypatch, files, [("app.py", 4)], taint=_taint_answer(), dominance=[_carried("app.py"), _carried("other.py"), *context]
    )
    assert row["provenance.joern.ok"] is True, row
    (answer,) = row["feature.joern.dominance"]
    assert "file lib/store.py line 3" in answer


@pytest.mark.parametrize(
    ("taint", "dominance", "reason"),
    [
        (_taint_answer({**_flow_at("app.py", 6, "download"), "sinkLine": "-1"}), [], "taint_row_unlocated"),
        (_taint_answer({**_flow_at("app.py", 6, "download"), "sinkLine": ""}), [], "taint_row_unlocated"),
        (_taint_answer(), [{**_DOMINANCE_ROWS[0], "opLine": "-1"}], "dominance_row_unlocated"),
        (_taint_answer(), [_carried("app.py", via_line="-1")], "dominance_row_unlocated"),
    ],
    ids=["sink-line-minus-one", "sink-line-missing", "operation-line-minus-one", "carrier-line-minus-one"],
)
def test_a_row_in_the_asked_file_without_a_line_fails(tmp_path, monkeypatch, taint, dominance, reason):
    context = _dominance_context([("download", 4, 6)])
    (row,) = _ask(tmp_path, monkeypatch, {"app.py": PY_APP}, [("app.py", 5)], taint=taint, dominance=[*dominance, *context])
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == reason
    assert row["feature.joern.flows"] == "engine did not start"
    assert shared._cause_statement(reason) == "engine did not start"


def test_the_census_names_a_file_only_by_its_own_path(tmp_path):
    assert not engine_session._file_in_graph("app.py", ["webapp.py"], tmp_path)
    assert not engine_session._file_in_graph("src/index.ts", ["packages/x/src/index.ts"], tmp_path)
    assert not engine_session._file_in_graph("packages/x/src/index.ts", ["index.ts"], tmp_path)
    assert not engine_session._file_in_graph("app.py", ["/elsewhere/app.py"], tmp_path)
    assert engine_session._file_in_graph("app.py", ["./app.py"], tmp_path)
    assert engine_session._file_in_graph("src/index.ts", ["packages/x/src/index.ts", "src/index.ts"], tmp_path)
    assert engine_session._file_in_graph("src/index.ts", [str(tmp_path / "src" / "index.ts")], tmp_path)


def test_a_failed_invocation_inside_a_row_fails_it(tmp_path, monkeypatch):
    # Two shards, the first of whose dominance queries exits 1: `query_across` skips it and returns the
    # second shard's answer, so the run hands back rows over a graph it only half asked.
    class _TwoShards(engine_session.JoernBackend):
        def build(self, root, **kwargs):
            result = super().build(root, **kwargs)
            if result is None:
                return None
            whole = result.run
            shards = [result.cpg_path, result.cpg_path]
            return dataclasses.replace(
                result, run=lambda query, params: whole(query, params) if query == "census" else self.query_across(shards, query, params)
            )

    monkeypatch.setattr(engine_session, "JoernBackend", _TwoShards)
    context = _dominance_context(["download"])
    engine = _SequencedEngine(dominance_answers=[1, context], taint_answers=[[_INVENTORY], [_INVENTORY]])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert engine.queries.count("dominance") == 2, engine.queries
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "engine_exit_1"
    assert row["provenance.joern.questions_started"] == 1
    assert row["provenance.joern.questions_answered"] == 0
    assert row["feature.joern.flows"] == "engine did not start"


def test_a_module_level_location_takes_only_module_level_rows(tmp_path, monkeypatch):
    context = [{"kind": "context_summary"}, _method("mod.py", "<module>", 1, 9), _method("mod.py", "f", 7, 9)]
    taint = _taint_answer(_flow_at("mod.py", 4, "<module>"), _flow_at("mod.py", 9, "f"))
    engine_commands = []

    class _Recording(_Answering):
        def __call__(self, command, **kwargs):
            engine_commands.append([str(part) for part in command])
            return super().__call__(command, **kwargs)

    module_row, function_row = _ask(
        tmp_path, monkeypatch, {"mod.py": PY_MODULE}, [("mod.py", 4), ("mod.py", 8)], taint=taint, dominance=context, engine_type=_Recording
    )
    assert module_row["provenance.joern.ok"] is True, module_row
    (flow,) = module_row["feature.joern.flows"]
    assert "file mod.py line 4" in flow
    (flow,) = function_row["feature.joern.flows"]
    assert "file mod.py line 9" in flow
    asked = [command for command in engine_commands if any(part.endswith("dominance.sc") for part in command)]
    assert "function=" in asked[0] and "function=f" in asked[1]


def test_a_module_level_location_needs_a_method_of_its_own_file(tmp_path, monkeypatch):
    files = {"src/index.ts": "console.log(1);\n", "packages/x/src/index.ts": TS_VULN_MAIN}
    (row,) = _ask(tmp_path, monkeypatch, files, [("src/index.ts", 1)], taint=_TWIN_TAINT, dominance=_TWIN_CONTEXT[:3])
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "dominance_function_unresolved"

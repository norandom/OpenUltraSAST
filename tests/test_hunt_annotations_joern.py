"""The joern producer: its closed cause list, its rendering, its failures and its instrument record."""

import errno
import tempfile

import pytest
from hunt_annotations_fixtures import (
    _CENSUS,
    _DOMINANCE_ROWS,
    _FLOW,
    _INVENTORY,
    GO_APP,
    PY_APP,
    TWO_HANDLERS,
    _cached_tree,
    _Counting,
    _joern_row,
    _run,
    _ScriptedEngine,
    _SequencedEngine,
    _stub_frontends,
    repository,
)

from openultrasast.cpg.backend import CpgResult
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION, BuildCensus, BuildEvidence, BuildInputProof, CensusContractError
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, JOERN_CAUSES, engine_edge, engine_session, shared
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

_SANITIZED_FLOW = {
    **_FLOW,
    "sanitized": True,
    "trace": [
        'app.py:download:5 [call] request.args.get("name")',
        "app.py:download:5 [call] ast.literal_eval(name)",
        'app.py:download:6 [call] open(os.path.join("/var/files", name))',
    ],
}


def _carried_evidence(*, files=("app.py",), source_bytes=100, graph_bytes=20, shards=1):
    evidence = object.__new__(BuildEvidence)
    object.__setattr__(
        evidence,
        "census",
        BuildCensus(
            files=len(files),
            methods=1,
            calls=1,
            file_names=tuple(files),
            overlays=("dataflowOss",),
            max_heap_mb=2048,
            shards=shards,
        ),
    )
    object.__setattr__(evidence, "input", BuildInputProof(files[0], max(1, source_bytes)))
    object.__setattr__(evidence, "source_bytes", source_bytes)
    object.__setattr__(evidence, "graph_bytes", graph_bytes)
    object.__setattr__(evidence, "contract_version", CENSUS_CONTRACT_VERSION)
    return evidence


def _session_from_evidence(tmp_path, monkeypatch, evidence):
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    calls = []
    cleanups = []
    result = CpgResult(
        tmp_path / "cpg.bin",
        lambda name, params: calls.append((name, params)) or (_ for _ in ()).throw(AssertionError("session launched a query")),
        cleanup=lambda: cleanups.append("cleanup"),
        build_evidence=evidence,
    )

    class _Backend:
        last_failure = ""

        def available(self):
            return True

        def build(self, built_root, *, language):
            assert built_root == root and language == "python"
            return result

    monkeypatch.setattr(engine_session, "_session_backend", lambda meter: _Backend())
    monkeypatch.setattr(engine_session, "_session_environment", lambda backend, ctx: lambda: {})
    monkeypatch.setattr(engine_session, "_build_root", lambda given, ctx: given)
    ctx = Context(root, change)
    session = engine_session._build_session(root, ctx, "python")
    return session, result, calls, cleanups, ctx


def _session_from_evidence_failure(tmp_path, monkeypatch, error, *, outcome="ok", status=0):
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")

    class _Backend:
        last_failure = ""
        last_evidence_failure = error

        def __init__(self, meter):
            self.meter = meter

        def available(self):
            return True

        def build(self, built_root, *, language):
            assert built_root == root and language == "python"
            self.meter._record(outcome, status)
            return None

    monkeypatch.setattr(engine_session, "_session_backend", lambda meter: _Backend(meter))
    monkeypatch.setattr(engine_session, "_session_environment", lambda backend, ctx: lambda: {})
    monkeypatch.setattr(engine_session, "_build_root", lambda given, ctx: given)
    return engine_session._build_session(root, Context(root, change), "python")


def test_joern_closed_cause_list_matches_the_design():
    # design.md, Amendment 3 (maintainer, 2026-12-05): two statements added to the four of "Producer `joern`";
    # Amendment 18 (2026-12-08): "engine out of memory" beside "engine timed out" and "engine did not start".
    assert JOERN_CAUSES == (
        "no source-to-sink path",
        "language not supported",
        "engine did not start",
        "engine timed out",
        "function not found in graph",
        "source could not be read",
        "engine out of memory",
        "engine work degraded",
    )


@pytest.mark.parametrize(
    ("reason", "statement"),
    [
        ("language_unsupported", "language not supported"),
        ("engine_timeout", "engine timed out"),
        ("engine_did_not_start", "engine did not start"),
        ("engine_exit_1", "engine did not start"),
        ("engine_undecodable", "engine did not start"),
        ("no_source_bytes", "engine did not start"),
        ("engine_failure", "engine did not start"),
        ("engine_build_refused: the php interpreter cannot read /case/a.php", "engine did not start"),
        ("taint_answer_not_a_list", "engine did not start"),
        ("taint_inventory_missing", "engine did not start"),
        ("taint_row_unlocated", "engine did not start"),
        ("dominance_answer_not_a_list", "engine did not start"),
        ("dominance_context_missing", "engine did not start"),
        ("dominance_row_unlocated", "engine did not start"),
        # The engine ran and its own account says the graph does not hold the asked subject: the function is not
        # among the file's methods, the file has no method at all, or the census does not list the file.
        ("dominance_function_unresolved", "function not found in graph"),
        ("dominance_scope_empty", "function not found in graph"),
        ("source_file_absent_from_graph", "function not found in graph"),
        # The producer could not read the checkout, or could not write the keyed commit out for the engine.
        ("source_unreadable: git exited 128: fatal: not a git repository", "source could not be read"),
        ("source_unreadable: OSError: [Errno 13] Permission denied: '/case/app.py'", "source could not be read"),
        ("source_unreadable: the export needs 9000 bytes and /small has 4096 free", "source could not be read"),
        # The tree-sitter grammar rejected the asked file (Amendment 18; E0's openniw page.tsx).
        ("source_parse_failed: webpage/app/page.tsx: source parse failed", "source could not be read"),
        # Memory exhaustion read from the engine's output, its status or the cgroup's OOM-kill count (Amendment 18).
        ("engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space", "engine out of memory"),
        ("engine_out_of_memory: Killed", "engine out of memory"),
        ("engine_out_of_memory", "engine out of memory"),
        ("graph_incomplete: frontend dropped 2 source files", "engine work degraded"),
        ("engine_recovered: startup invocation exit_1 was recovered", "engine work degraded"),
        # A reason that only resembles one of the new ones keeps the general statement.
        ("dominance_function_unresolved: and more", "engine did not start"),
        ("source_unreadable_elsewhere", "engine did not start"),
        ("source_parse_failed_elsewhere", "engine did not start"),
        ("engine_out_of_memory_elsewhere", "engine did not start"),
    ],
)
def test_failure_reasons_map_to_the_closed_list(reason, statement):
    assert shared._cause_statement(reason) == statement
    assert statement in JOERN_CAUSES


@pytest.mark.parametrize("code", ["source_path_escape", "source_unreadable"])
def test_source_evidence_failures_use_the_bounded_shared_reason(code):
    reason = shared._evidence_reason(CensusContractError(code, "cannot open " + "x" * 300))
    assert reason.startswith(f"source_unreadable: census_contract_{code}: cannot open ")
    assert len(reason) <= 240
    assert shared._cause_statement(reason) == "source could not be read"


@pytest.mark.parametrize(
    "code",
    ["missing_fence", "malformed_payload", "missing_field", "invalid_value", "version_mismatch", "saved_graph_missing", "partial_shard"],
)
def test_other_census_failures_use_the_closed_contract_reason(code):
    reason = shared._evidence_reason(CensusContractError(code, "internal detail must not become identity"))
    assert reason == f"engine_failure: census_contract_{code}"
    assert shared._cause_statement(reason) == "engine did not start"


def test_current_joern_writer_declares_and_emits_the_complete_evidence_set(tmp_path, monkeypatch):
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    names = {"input_proof_path", "input_proof_bytes", "graph_bytes", "questions_started", "questions_answered"}
    assert shared.JOERN_VERSION == "7"
    assert {f"provenance.joern.{name}" for name in names} <= set(JOERN.columns)
    assert row["provenance.joern.input_proof_path"] is None or isinstance(row["provenance.joern.input_proof_path"], str)
    assert all(type(row[f"provenance.joern.{name}"]) is int for name in names - {"input_proof_path"})
    assert 0 <= row["provenance.joern.questions_answered"] <= row["provenance.joern.questions_started"]


def test_current_carried_evidence_reaches_the_existing_questions_without_a_census_query(tmp_path, monkeypatch):
    root, change = _cached_tree(tmp_path)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)

    (row,) = _run(monkeypatch, None, root, change, [("app.py", 4)], engine)

    scripts = [part.rsplit("/", 1)[-1] for command in engine.commands for part in command if part.endswith(".sc")]
    assert "census.sc" not in scripts
    assert engine.queries == ["dominance", "taint"]
    assert row["provenance.joern.ok"] is True, row


def test_complete_evidence_queries_the_installed_graph_then_reuses_only_the_annotation(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, "sha256:" + "cd" * 32)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)

    (fresh,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)

    scripts = [part.rsplit("/", 1)[-1] for command in engine.commands for part in command if part.endswith(".sc")]
    assert "census.sc" not in scripts
    overlay = next(command for command in engine.commands if any(part.endswith("overlay.sc") for part in command))
    installed = next(part.split("=", 1)[1] for part in overlay if part.startswith("cpgFile="))
    questions = [command for command in engine.commands if any(part.endswith(("dominance.sc", "taint.sc")) for part in command)]
    assert questions and all(f"cpgFile={installed}" in command for command in questions)
    assert fresh["provenance.joern.cache"] == "stored"
    assert fresh["provenance.joern.input_proof_path"] == "app.py"
    assert fresh["provenance.joern.input_proof_bytes"] > 0 and fresh["provenance.joern.graph_bytes"] > 0
    assert (fresh["provenance.joern.questions_started"], fresh["provenance.joern.questions_answered"]) == (2, 2)

    idle = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (hit,) = _run(monkeypatch, store, root, change, [("app.py", 4)], idle)
    assert idle.invocations == 0 and hit["provenance.joern.cache"] == "hit"
    assert hit["feature.joern.flows"] == fresh["feature.joern.flows"]
    assert hit["provenance.joern.input_proof_path"] is None
    assert (hit["provenance.joern.input_proof_bytes"], hit["provenance.joern.graph_bytes"]) == (0, 0)
    assert (hit["provenance.joern.questions_started"], hit["provenance.joern.questions_answered"]) == (0, 0)


def test_exit_zero_contract_rejection_starts_no_question_and_stores_no_success(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, "sha256:" + "cd" * 32)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    incomplete = {name: value for name, value in _CENSUS.items() if name != "methods"}
    engine = _Counting(census=incomplete, taint=[_FLOW], dominance=_DOMINANCE_ROWS)

    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)

    assert row["provenance.joern.reason"] == "engine_failure: census_contract_missing_field"
    assert engine.queries == []
    assert not any(part.endswith("census.sc") for command in engine.commands for part in command)
    assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


@pytest.mark.parametrize(
    ("evidence", "reason"),
    [
        (None, "engine_failure"),
        (_carried_evidence(source_bytes=0), "no_source_bytes"),
        (_carried_evidence(shards=2), "graph_incomplete: graph has 2 shards"),
    ],
    ids=["missing", "zero-source", "multiple-shards"],
)
def test_rejected_carried_evidence_is_disposed_once_and_never_queried_or_stored(tmp_path, monkeypatch, evidence, reason):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, "sha256:" + "cd" * 32)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    queries = []
    cleanups = []
    result = CpgResult(
        tmp_path / "cpg.bin",
        lambda name, params: queries.append((name, params)) or None,
        cleanup=lambda: cleanups.append("cleanup"),
        build_evidence=evidence,
    )

    class _Backend:
        last_failure = ""
        last_evidence_failure = None

        def available(self):
            return True

        def build(self, built_root, *, language):
            assert built_root == root and language == "python"
            return result

    monkeypatch.setattr(engine_session, "_session_backend", lambda meter: _Backend())
    monkeypatch.setattr(engine_session, "_session_environment", lambda backend, ctx: lambda: {})
    monkeypatch.setattr(engine_session, "_build_root", lambda given, ctx: given)

    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting())

    assert row["provenance.joern.reason"] == reason
    assert row["provenance.joern.cache"] == "not_stored"
    assert row["provenance.joern.questions_started"] == row["provenance.joern.questions_answered"] == 0
    assert queries == [] and cleanups == ["cleanup"]
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


def test_asked_file_absent_from_carried_evidence_starts_no_question_or_success_store(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, "sha256:" + "cd" * 32)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    queries = []
    result = CpgResult(
        tmp_path / "cpg.bin",
        lambda name, params: queries.append((name, params)) or None,
        build_evidence=_carried_evidence(files=("other.py",)),
    )

    class _Backend:
        last_failure = ""
        last_evidence_failure = None

        def available(self):
            return True

        def build(self, built_root, *, language):
            return result

    monkeypatch.setattr(engine_session, "_session_backend", lambda meter: _Backend())
    monkeypatch.setattr(engine_session, "_session_environment", lambda backend, ctx: lambda: {})
    monkeypatch.setattr(engine_session, "_build_root", lambda given, ctx: given)

    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting())

    assert row["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert row["provenance.joern.cache"] == "not_stored"
    assert row["provenance.joern.questions_started"] == row["provenance.joern.questions_answered"] == 0
    assert queries == [] and store.blob_names(module.JOERN_CACHE_PREFIX) == []


def test_current_carried_evidence_populates_the_session_without_a_query(tmp_path, monkeypatch):
    evidence = _carried_evidence(source_bytes=100, graph_bytes=20)
    session, result, calls, cleanups, ctx = _session_from_evidence(tmp_path, monkeypatch, evidence)

    assert session.result is result and session.reason is None
    assert session.graph_files == ("app.py",) and session.source_bytes == 100
    assert session.input_proof_path == "app.py" and session.input_proof_bytes == 100
    assert session.graph_bytes == 20 and session.contract_version == CENSUS_CONTRACT_VERSION
    assert calls == [] and cleanups == []
    assert ctx.root == tmp_path


def test_a_session_without_carried_evidence_is_rejected_without_a_query(tmp_path, monkeypatch):
    session, result, calls, cleanups, _ = _session_from_evidence(tmp_path, monkeypatch, None)

    assert session.result is None and session.reason == "engine_failure"
    assert calls == [] and cleanups == ["cleanup"]
    assert result.build_evidence is None


@pytest.mark.parametrize(
    ("source_bytes", "graph_bytes", "reason"),
    [(0, 20, "no_source_bytes"), (100, 0, "engine_failure")],
)
def test_a_session_with_zero_carried_bytes_is_rejected_without_a_query(tmp_path, monkeypatch, source_bytes, graph_bytes, reason):
    session, _, calls, cleanups, _ = _session_from_evidence(
        tmp_path,
        monkeypatch,
        _carried_evidence(source_bytes=source_bytes, graph_bytes=graph_bytes),
    )

    assert session.result is None and session.reason == reason
    assert calls == [] and cleanups == ["cleanup"]


def test_a_multiple_shard_session_is_incomplete_without_a_query(tmp_path, monkeypatch):
    session, _, calls, cleanups, _ = _session_from_evidence(
        tmp_path,
        monkeypatch,
        _carried_evidence(files=("app.py", "other.py"), source_bytes=100, graph_bytes=20, shards=2),
    )

    assert session.result is None and session.reason == "graph_incomplete: graph has 2 shards"
    assert session.source_bytes == 100 and session.graph_files == ("app.py", "other.py")
    assert calls == [] and cleanups == ["cleanup"]


def test_an_absent_asked_file_stops_before_questions_without_a_census_query(tmp_path, monkeypatch):
    root, change = _cached_tree(tmp_path, extra={"other.py": "x = 1\n"})
    engine = _Counting(census={**_CENSUS, "file_names": ["other.py"]}, taint=[_FLOW], dominance=_DOMINANCE_ROWS)

    (row,) = _run(monkeypatch, None, root, change, [("app.py", 4)], engine)

    scripts = [part.rsplit("/", 1)[-1] for command in engine.commands for part in command if part.endswith(".sc")]
    assert "census.sc" not in scripts and engine.queries == []
    assert row["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert row["provenance.joern.input_proof_path"] == "other.py"
    assert row["provenance.joern.input_proof_bytes"] > 0
    assert row["provenance.joern.graph_bytes"] > 0
    assert row["provenance.joern.questions_started"] == 0
    assert row["provenance.joern.questions_answered"] == 0


def test_a_successful_row_projects_carried_proof_and_two_answered_questions(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW], dominance=_DOMINANCE_ROWS))

    assert row["provenance.joern.input_proof_path"] == "app.py"
    assert row["provenance.joern.input_proof_bytes"] == len(PY_APP.encode("utf-8"))
    assert row["provenance.joern.graph_bytes"] > 0
    assert row["provenance.joern.questions_started"] == 2
    assert row["provenance.joern.questions_answered"] == 2


def test_a_failed_dominance_question_is_started_but_not_answered(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _SequencedEngine(dominance_answers=["timeout"]))

    assert row["provenance.joern.reason"] == "engine_timeout"
    assert row["provenance.joern.questions_started"] == 1
    assert row["provenance.joern.questions_answered"] == 0


def test_a_failed_taint_question_keeps_the_answered_dominance_delta(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _SequencedEngine(taint_answers=["timeout"]))

    assert row["provenance.joern.reason"] == "engine_timeout"
    assert row["provenance.joern.questions_started"] == 2
    assert row["provenance.joern.questions_answered"] == 1


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("source_unreadable", "source_unreadable: census_contract_source_unreadable: cannot read source"),
        ("invalid_value", "engine_failure: census_contract_invalid_value"),
    ],
)
def test_typed_evidence_failure_is_projected_after_a_successful_engine_call(tmp_path, monkeypatch, code, expected):
    session = _session_from_evidence_failure(tmp_path, monkeypatch, CensusContractError(code, "cannot read source"))

    assert session.result is None
    assert session.reason == expected
    assert session.meter.exit_status == 0


def test_a_nonzero_engine_call_remains_decisive_over_a_typed_evidence_failure(tmp_path, monkeypatch):
    session = _session_from_evidence_failure(
        tmp_path,
        monkeypatch,
        CensusContractError("invalid_value", "later contract symptom"),
        outcome="exit_7",
        status=7,
    )

    assert session.result is None
    assert session.reason == "engine_exit_7"
    assert session.meter.exit_status == 7


def test_a_flow_is_rendered_as_ordered_steps(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    (flow,) = row["feature.joern.flows"]
    lines = flow.splitlines()
    assert 'source request.args.get("name") kind framework' in lines
    assert 'step 1 app.py:download:5 [call] request.args.get("name")' in lines
    assert "step 2 app.py:download:5 [identifier] name" in lines
    assert 'sink open(os.path.join("/var/files", name)) file app.py line 6 method download' in lines
    assert "sanitizers none" in lines
    assert "sanitized no" in lines
    positions = [
        lines.index('source request.args.get("name") kind framework'),
        lines.index('step 1 app.py:download:5 [call] request.args.get("name")'),
        lines.index('sink open(os.path.join("/var/files", name)) file app.py line 6 method download'),
        lines.index("sanitizers none"),
    ]
    assert positions == sorted(positions)


def test_sanitizers_on_the_path_are_named(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_SANITIZED_FLOW]))
    (flow,) = row["feature.joern.flows"]
    assert "sanitizers ast.literal_eval" in flow.splitlines()
    assert "sanitized yes" in flow.splitlines()


def test_the_dominance_answer_names_operation_guard_and_dominance(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    answers = row["feature.joern.dominance"]
    assert len(answers) == 1, "a row of another function is not this location's answer"
    lines = answers[0].splitlines()
    assert 'operation db.execute("SELECT * FROM files WHERE id = " + name) file app.py line 6 method download' in lines
    assert "guard assert_owner(request.user)" in lines
    assert "guard dominates yes" in lines


def test_no_path_is_a_result_of_a_query_that_ran(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_INVENTORY]))
    assert row["feature.joern.flows"] == "no source-to-sink path"
    assert row["feature.joern.dominance"] == []
    assert row["provenance.joern.ok"] is True
    assert row["provenance.joern.bytes_read"] > 0


def test_a_language_without_specs_is_a_failure(tmp_path, monkeypatch):
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(), text=GO_APP, name="tool.go", line=1)
    assert row["feature.joern.flows"] == "language not supported"
    assert row["feature.joern.dominance"] == "language not supported"
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "language_unsupported"
    assert row["provenance.joern.bytes_read"] == 0


def test_an_absent_engine_is_a_failure(tmp_path, monkeypatch):
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "off")
    row = JOERN.compute(root, change, "app.py", 4, Context(root, change))
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["feature.joern.dominance"] == "engine did not start"
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_did_not_start"
    assert row["provenance.joern.exit_status"] is None


def test_a_timed_out_engine_is_a_failure(tmp_path, monkeypatch):
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(timeout=True))
    assert row["feature.joern.flows"] == "engine timed out"
    assert row["feature.joern.dominance"] == "engine timed out"
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_timeout"
    assert row["provenance.joern.startup_seconds"] >= 0


def test_a_nonzero_engine_exit_is_a_failure(tmp_path, monkeypatch):
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(exit_code=1))
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["feature.joern.dominance"] == "engine did not start"
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_exit_1"
    assert row["provenance.joern.exit_status"] == 1
    assert row["provenance.joern.bytes_read"] == 0


def test_a_graph_without_source_bytes_is_a_failure(tmp_path, monkeypatch):
    census = {"files": "0", "methods": "0", "file_names": [], "overlays": "", "maxHeapMB": "2048"}
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(census=census))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_failure: census_contract_invalid_value"
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["provenance.joern.bytes_read"] == 0


def test_a_graph_that_never_read_the_location_is_a_failure(tmp_path, monkeypatch):
    census = {"files": "1", "methods": "1", "file_names": ["other.py"], "overlays": "dataflowOss", "maxHeapMB": "2048"}
    # The graph read a real file -- nonzero bytes -- just not this one, so the census is the only failure.
    root, change = repository(tmp_path, PY_APP, extra={"other.py": "x = 1\n"}, lines=[[4, 4]], name="app.py")
    _stub_frontends(tmp_path, monkeypatch)
    monkeypatch.setattr(engine_edge, "_engine_call", _ScriptedEngine(census=census, taint=[_FLOW]))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    row = JOERN.compute(root, change, "app.py", 4, Context(root, change))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert row["feature.joern.flows"] == "function not found in graph"
    assert row["feature.joern.dominance"] == "function not found in graph"
    assert row["provenance.joern.bytes_read"] > 0


def test_the_record_holds_the_instrument_fields(tmp_path, monkeypatch):
    digest = "sha256:" + "ab" * 32
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, digest)
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW]))
    assert row["provenance.joern.ok"] is True
    assert row["provenance.joern.reason"] is None
    # Version 2 (task 2.5): the statements of a failure and the subject of a decorator line changed.
    # Version 3 (task 2.8): a repeated method name resolves by Joern's numbered name on the subject's own lines.
    # Version 4 (task 4.4 part b): engine failures read their real cause; a source the parser rejects is unreadable.
    # Version 5 (task 4.6): an apparent answer over unclean engine work is a failed annotation.
    # Version 6 (task 4.7): a row without a question reports its shared start-up/census status.
    assert row["provenance.joern.version"] == "7"
    assert row["provenance.joern.bytes_read"] == len(PY_APP.encode("utf-8"))
    assert row["provenance.joern.image_digest"] == digest
    assert row["provenance.joern.exit_status"] == 0
    assert row["provenance.joern.startup_seconds"] >= 0
    assert row["provenance.joern.query_seconds"] >= 0
    assert "provenance.joern.joern_version" in row


def test_the_engine_builds_once_per_revision(tmp_path, monkeypatch):
    root, change = repository(tmp_path, TWO_HANDLERS, lines=[[1, 3], [6, 8]], name="app.py")
    _stub_frontends(tmp_path, monkeypatch)
    # The sink of `download` in TWO_HANDLERS is line 3; `remove` (lines 6-8) holds none of it.
    engine = _ScriptedEngine(taint=[{**_FLOW, "sinkLine": "3"}])
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    first = JOERN.compute(root, change, "app.py", 1, ctx)
    second = JOERN.compute(root, change, "app.py", 6, ctx)
    assert engine.builds == 1
    assert engine.queries.count("taint") == 2 and engine.queries.count("dominance") == 2
    assert isinstance(first["feature.joern.flows"], list)
    assert second["feature.joern.flows"] == "no source-to-sink path"
    assert first["provenance.joern.ok"] is True and second["provenance.joern.ok"] is True
    assert first["provenance.joern.questions_started"] == first["provenance.joern.questions_answered"] == 2
    assert second["provenance.joern.questions_started"] == second["provenance.joern.questions_answered"] == 2


# ---- a failed row never carries a result ----


def test_a_failed_row_carries_the_cause_in_both_columns(tmp_path, monkeypatch):
    census = {**_CENSUS, "file_names": ["/elsewhere/app.py"]}
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(census=census, taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"].startswith("source_unreadable: census_contract_source_unreadable:")
    assert row["provenance.joern.bytes_read"] == 0
    assert row["feature.joern.flows"] == "source could not be read"
    assert row["feature.joern.dominance"] == "source could not be read"


# ---- the reason names the failure that produced this row ----


def test_the_reason_names_this_rows_failure_not_an_earlier_one(tmp_path, monkeypatch):
    root, change = repository(tmp_path, TWO_HANDLERS, lines=[[1, 3], [6, 8]], name="app.py")
    _stub_frontends(tmp_path, monkeypatch)
    engine = _SequencedEngine(taint_answers=["timeout", 1])
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    first = JOERN.compute(root, change, "app.py", 1, ctx)
    second = JOERN.compute(root, change, "app.py", 6, ctx)
    assert first["provenance.joern.reason"] == "engine_timeout"
    assert first["feature.joern.flows"] == "engine timed out"
    # The timed-out question has no exit status of its own, and carries no other call's (task 4.4 part b).
    assert first["provenance.joern.exit_status"] is None
    assert second["provenance.joern.exit_status"] == 1
    assert second["provenance.joern.reason"] == "engine_exit_1"
    assert second["feature.joern.flows"] == "engine did not start"


def test_a_row_without_a_question_does_not_inherit_an_earlier_rows_exit_status(tmp_path, monkeypatch):
    root, change = repository(
        tmp_path,
        PY_APP,
        extra={"other.py": "def other():\n    return 1\n"},
        lines=[[4, 4]],
        name="app.py",
    )
    _stub_frontends(tmp_path, monkeypatch)
    engine = _SequencedEngine(taint_answers=[7])
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)

    first = JOERN.compute(root, change, "app.py", 4, ctx)
    calls_after_first = (engine.builds, tuple(engine.queries))
    second = JOERN.compute(root, change, "other.py", 1, ctx)

    assert first["provenance.joern.exit_status"] == 7
    assert calls_after_first == (1, ("dominance", "taint"))
    assert (engine.builds, tuple(engine.queries)) == calls_after_first
    assert second["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert second["provenance.joern.bytes_read"] == first["provenance.joern.bytes_read"] > 0
    assert second["provenance.joern.startup_seconds"] == first["provenance.joern.startup_seconds"]
    assert second["provenance.joern.query_seconds"] == 0.0
    assert second["provenance.joern.exit_status"] == 0


def test_an_unreadable_source_tree_says_the_source_could_not_be_read(tmp_path, monkeypatch):
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    engine = _Counting(taint=[_FLOW])
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")

    def unreadable(given, ctx):
        raise engine_session._ExportRefused("git cannot read the source tree")

    monkeypatch.setattr(engine_session, "_build_root", unreadable)
    row = JOERN.compute(root, change, "app.py", 4, Context(root, change))

    assert engine.invocations == 0
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"].startswith("source_unreadable"), row["provenance.joern.reason"]
    assert row["feature.joern.flows"] == "source could not be read"
    assert row["feature.joern.dominance"] == "source could not be read"


def test_no_home_directory_for_the_engine_is_not_an_unreadable_source(tmp_path, monkeypatch):
    # The checkout reads and its commit is written out; what fails is the engine's own HOME under TMPDIR.
    real = tempfile.mkdtemp
    homes = []

    def mkdtemp(*args, **kwargs):
        if kwargs.get("prefix") == "ousast-home-":
            homes.append(kwargs)
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(*args, **kwargs)

    monkeypatch.setattr(engine_session.tempfile, "mkdtemp", mkdtemp)
    engine = _ScriptedEngine(taint=[_FLOW])
    row = _joern_row(tmp_path, monkeypatch, engine)
    # The instrument: the HOME was asked for and refused, and no engine process was started without one.
    assert len(homes) == 1 and engine.builds == 0 and engine.queries == []
    assert row["provenance.joern.ok"] is False, row
    reason = row["provenance.joern.reason"]
    assert reason.startswith("engine_did_not_start: no home directory for the engine (OSError: "), reason
    assert "No space left on device" in reason
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["feature.joern.dominance"] == "engine did not start"
    assert reason not in module.JOERN_STORED_FAILURES


def test_a_build_the_backend_refused_by_name_keeps_the_backends_reason(tmp_path, monkeypatch):
    why = "the php interpreter cannot read /case/index.php, so the frontend would parse nothing"

    class _Refusing(engine_session.JoernBackend):
        def build(self, root, **kwargs):
            self.last_failure = why
            return None

    monkeypatch.setattr(engine_session, "JoernBackend", _Refusing)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW]))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == f"engine_build_refused: {why}"
    assert row["feature.joern.flows"] == "engine did not start"


def test_the_other_files_of_a_change_do_not_choose_the_build(tmp_path, monkeypatch):
    # Task 2.7 told the build the change's dominant language, here Go (two Go files to one Python file), and the Python
    # row read "engine_build_refused" for a language it was never asked about. Task 2.9: the row's own file decides.
    root, change = repository(tmp_path, PY_APP, extra={"a.go": GO_APP, "b.go": GO_APP}, lines=[[4, 4]], name="app.py")
    _stub_frontends(tmp_path, monkeypatch)
    engine = _ScriptedEngine(taint=[_FLOW])
    commands = []
    monkeypatch.setattr(engine_edge, "_engine_call", lambda command, **kwargs: commands.append(command) or engine(command, **kwargs))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    row = JOERN.compute(root, change, "app.py", 4, Context(root, change))
    assert row["provenance.joern.reason"] is None, row["provenance.joern.reason"]
    assert row["provenance.joern.ok"] is True and isinstance(row["feature.joern.flows"], list)
    assert engine.builds == 1
    (build,) = [command for command in commands if not any(str(part).endswith(".sc") for part in command)]
    assert build[0].endswith("pysrc2cpg") and "--language" not in build, build

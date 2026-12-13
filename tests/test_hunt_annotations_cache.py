"""The cache through the memory store: what is stored, what comes back, and the model answers."""

import json
import logging
import subprocess

import pytest
from hunt_annotations_fixtures import (
    _CENSUS,
    _DOMINANCE_ROWS,
    _FLOW,
    _IMAGE_DIGEST,
    GO_APP,
    PY_APP,
    TWO_HANDLERS,
    _cached_tree,
    _Counting,
    _dominance_context,
    _entry_path,
    _features,
    _flow_at,
    _run,
    _SequencedEngine,
    _stub_frontends,
    _taint_answer,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt import annotations as module
from openultrasast.hunt import producers, runner
from openultrasast.hunt.annotations import JOERN, engine_edge, engine_row, engine_session, shared
from openultrasast.hunt.annotations import cache as cache_module
from openultrasast.hunt.annotations.cache_key import _CacheSlot, _Key
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore


class _CountingSequenced(_Counting, _SequencedEngine):
    """A counting engine whose taint and dominance questions answer from a list."""


def test_the_cache_states_are_a_closed_list():
    assert module.JOERN_CACHE_STATES == (
        "hit",
        "stored",
        "not_stored",
        "unreadable",
        "store_error",
        "off_no_store",
        "off_no_image_digest",
        "off_no_repository",
        "off_dirty_tree",
        "off_no_key",
        "off_no_utf8_locale",
    )
    assert "provenance.joern.cache" in JOERN.columns and "provenance.joern.cache_key" in JOERN.columns


def test_the_stored_failures_are_a_closed_list():
    # The maintainer's decision of 2026-12-05: failures the engine gives again for the same key, and no other.
    assert module.JOERN_STORED_FAILURES == (
        "dominance_function_unresolved",
        "source_file_absent_from_graph",
        "dominance_scope_empty",
        "dominance_context_missing",
        "taint_row_unlocated",
        "dominance_row_unlocated",
        "taint_answer_not_a_list",
        "dominance_answer_not_a_list",
        "taint_inventory_missing",
    )
    # Every listed reason has its own stored-and-read-back case below, and states a failure, never "no path".
    assert set(_STORED_FAILURES) == set(module.JOERN_STORED_FAILURES)
    not_in_graph = {"dominance_function_unresolved", "source_file_absent_from_graph", "dominance_scope_empty"}
    for reason in module.JOERN_STORED_FAILURES:
        expected = "function not found in graph" if reason in not_in_graph else "engine did not start"
        assert shared._cause_statement(reason) == expected, reason
    # "source could not be read" is never stored: whether a checkout can be read or written out is the machine's
    # state (permissions, a mount, free space), not the key's (design.md, Amendment 2).
    assert not any(shared._cause_statement(reason) == "source could not be read" for reason in module.JOERN_STORED_FAILURES)


def test_a_second_run_on_unchanged_input_starts_no_engine_and_returns_the_same_bytes(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    first_engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], first_engine)
    # The instrument first: the first run did start the engine and did deliver a flow and a dominance answer.
    assert first_engine.invocations > 0
    assert first["provenance.joern.ok"] is True, first
    assert first["feature.joern.flows"] and first["feature.joern.dominance"]
    assert first["provenance.joern.cache"] == "stored"

    class _NoBackend:
        def __init__(self, *args, **kwargs):
            raise AssertionError("a cache hit built an engine backend")

    second_engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    monkeypatch.setattr(engine_edge, "_engine_call", second_engine)
    monkeypatch.setattr(engine_session, "JoernBackend", _NoBackend)
    ctx = Context(root, change)
    second = module.joern_producer(store).compute(root, change, "app.py", 4, ctx)
    assert second_engine.invocations == 0
    assert shared._ENGINE_KEY not in ctx.__dict__, "a cache hit opened an engine session"
    assert _features(second) == _features(first)
    assert set(second) == set(first)
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "hit"
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    # The row says no engine ran for it: no exit status and no engine seconds, never the stored run's.
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0
    assert second["provenance.joern.query_seconds"] == 0.0
    # What this run read to key the row: the asked file.
    assert second["provenance.joern.bytes_read"] == len(PY_APP.encode("utf-8"))
    assert second["provenance.joern.image_digest"] == _IMAGE_DIGEST
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == [first["provenance.joern.cache_key"]]


# A deterministic failure is stored and read back like a result (maintainer decision, 2026-12-05): each listed
# reason, from the scripted engine's answers. The tree holds other.py so a graph of only that file reads bytes.
_STORED_FAILURES = {
    "dominance_function_unresolved": lambda: _Counting(taint=[_FLOW], methods=("other",)),
    "source_file_absent_from_graph": lambda: _Counting(census={**_CENSUS, "file_names": ["other.py"]}, taint=[_FLOW]),
    "dominance_scope_empty": lambda: _CountingSequenced(dominance_answers=[_dominance_context([])]),
    "dominance_context_missing": lambda: _CountingSequenced(dominance_answers=[_DOMINANCE_ROWS]),
    "taint_row_unlocated": lambda: _CountingSequenced(taint_answers=[_taint_answer({**_flow_at("app.py", 6, "download"), "sinkLine": ""})]),
    "dominance_row_unlocated": lambda: _CountingSequenced(
        dominance_answers=[[{**_DOMINANCE_ROWS[0], "opLine": "-1"}, *_dominance_context(["download"])]]
    ),
    "taint_answer_not_a_list": lambda: _CountingSequenced(taint_answers=[{"oops": 1}]),
    "dominance_answer_not_a_list": lambda: _CountingSequenced(dominance_answers=[{"oops": 1}]),
    "taint_inventory_missing": lambda: _CountingSequenced(taint_answers=[[_FLOW]]),
}


@pytest.mark.parametrize("reason", sorted(_STORED_FAILURES))
def test_a_deterministic_failure_is_stored_and_comes_back_without_the_engine(tmp_path, monkeypatch, reason):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"other.py": "x = 1\n"})
    store = FileStore(tmp_path / "store")
    first_engine = _STORED_FAILURES[reason]()
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], first_engine)
    # The instrument: the engine ran, exited 0 and read bytes, and the row failed for exactly this reason.
    assert first_engine.invocations > 0
    assert first["provenance.joern.ok"] is False, first
    assert first["provenance.joern.reason"] == reason
    statement = shared._cause_statement(reason)
    assert first["feature.joern.flows"] == statement and first["feature.joern.dominance"] == statement
    assert first["provenance.joern.exit_status"] == 0 and first["provenance.joern.bytes_read"] > 0
    assert first["provenance.joern.cache"] == "stored"
    key = first["provenance.joern.cache_key"]
    entry = json.loads(_entry_path(tmp_path, key).read_bytes())
    assert entry["outcome"] == "failure" and entry["reason"] == reason
    assert entry["columns"] == {"flows": statement, "dominance": statement}
    second_engine = _STORED_FAILURES[reason]()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], second_engine)
    assert second_engine.invocations == 0
    assert second["provenance.joern.cache"] == "hit" and second["provenance.joern.cache_key"] == key
    assert _features(second) == _features(first)
    assert second["provenance.joern.ok"] is False and second["provenance.joern.reason"] == reason
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0 and second["provenance.joern.query_seconds"] == 0.0
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == [key]


def test_a_second_run_on_an_unresolved_function_starts_no_engine_and_returns_the_same_failure(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    first_engine = _Counting(taint=[_FLOW], methods=("other",))
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], first_engine)
    assert first_engine.invocations > 0 and first_engine.queries == ["dominance"]
    assert first["provenance.joern.reason"] == "dominance_function_unresolved", first
    assert first["provenance.joern.cache"] == "stored"

    class _NoBackend:
        def __init__(self, *args, **kwargs):
            raise AssertionError("a cache hit built an engine backend")

    second_engine = _Counting(taint=[_FLOW], methods=("other",))
    monkeypatch.setattr(engine_edge, "_engine_call", second_engine)
    monkeypatch.setattr(engine_session, "JoernBackend", _NoBackend)
    ctx = Context(root, change)
    second = module.joern_producer(store).compute(root, change, "app.py", 4, ctx)
    assert second_engine.invocations == 0
    assert shared._ENGINE_KEY not in ctx.__dict__, "a cache hit opened an engine session"
    assert _features(second) == _features(first)
    assert set(second) == set(first)
    assert second["provenance.joern.ok"] is False
    assert second["provenance.joern.reason"] == "dominance_function_unresolved"
    assert second["provenance.joern.cache"] == "hit"
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0 and second["provenance.joern.query_seconds"] == 0.0


def test_an_entry_stored_in_the_wording_before_task_2_5_is_never_served(tmp_path, monkeypatch):
    # The producer of version 1 stated an unresolved function as "engine did not start", and stored it so.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    real = shared._cause_statement
    with monkeypatch.context() as earlier:
        earlier.setattr(shared, "JOERN_VERSION", "1")
        earlier.setattr(
            shared,
            "_cause_statement",
            lambda reason: real(reason) if reason in ("language_unsupported", "engine_timeout") else "engine did not start",
        )
        (old,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], methods=("other",)))
    assert old["provenance.joern.cache"] == "stored", old
    assert old["provenance.joern.reason"] == "dominance_function_unresolved"
    assert old["feature.joern.flows"] == "engine did not start"
    engine = _Counting(taint=[_FLOW], methods=("other",))
    (new,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "an entry of the earlier wording stood in for the engine's answer"
    # A miss under another key, not an unreadable entry under the same one: the producer version is in the key.
    assert new["provenance.joern.cache"] == "stored", new
    assert new["provenance.joern.cache_key"] != old["provenance.joern.cache_key"]
    assert new["feature.joern.flows"] == "function not found in graph"
    assert new["feature.joern.dominance"] == "function not found in graph"
    assert sorted(store.blob_names(module.JOERN_CACHE_PREFIX)) == sorted(
        [old["provenance.joern.cache_key"], new["provenance.joern.cache_key"]]
    )


@pytest.mark.parametrize(
    ("make_engine", "reason"),
    [
        (lambda: _Counting(timeout=True), "engine_timeout"),
        (lambda: _Counting(exit_code=1), "engine_exit_1"),
        (
            lambda: _Counting(census={**_CENSUS, "files": "0", "file_names": []}),
            "engine_failure: census_contract_invalid_value",
        ),
    ],
    ids=["timeout", "exit-1", "no-source-bytes"],
)
def test_a_transient_failure_is_never_stored(tmp_path, monkeypatch, make_engine, reason):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    for _ in range(2):
        engine = make_engine()
        (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
        assert engine.invocations > 0, "a failure off the list is computed again, never read back"
        assert row["provenance.joern.ok"] is False, row
        assert row["provenance.joern.reason"] == reason
        assert row["provenance.joern.cache"] == "not_stored"
        assert row["provenance.joern.cache_key"]
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


@pytest.mark.parametrize(
    ("raised", "reason"),
    [
        (lambda: producers._Absent("engine_timeout"), "engine_timeout"),
        (lambda: producers._Absent("engine_exit_137"), "engine_exit_137"),
        (lambda: producers._Absent("engine_did_not_start"), "engine_did_not_start"),
        (lambda: producers._Absent("engine_failure"), "engine_failure"),
        (lambda: producers._Absent("engine_build_refused: the php interpreter cannot read /case/a.php"), None),
        (lambda: OSError("Permission denied"), "source_unreadable: OSError: Permission denied"),
        (lambda: producers._Absent("no_source_bytes"), "no_source_bytes"),
        (lambda: producers._Absent("language_unsupported"), "language_unsupported"),
        (lambda: ValueError("an unforeseen answer"), "ValueError"),
        (lambda: producers._Absent("dominance_function_unresolved: and more"), None),
    ],
    ids=[
        "engine-timeout",
        "engine-exit",
        "engine-did-not-start",
        "engine-failure",
        "engine-build-refused",
        "source-unreadable",
        "no-source-bytes",
        "language-unsupported",
        "unlisted-exception",
        "listed-name-with-more",
    ],
)
def test_a_failure_off_the_list_is_never_stored_even_after_clean_engine_work(tmp_path, monkeypatch, raised, reason):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    real = engine_row._joern
    expected = reason or raised().reason

    def failing(*args):
        real(*args)  # the whole engine work of the row, clean: the build, the census and both questions answered
        raise raised()

    monkeypatch.setattr(engine_row, "_joern", failing)
    for _ in range(2):
        engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
        (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
        assert engine.queries == ["dominance", "taint"], "the engine work this row stands on ran in full"
        assert row["provenance.joern.ok"] is False, row
        assert row["provenance.joern.reason"] == expected
        assert row["provenance.joern.cache"] == "not_stored"
        assert row["provenance.joern.cache_key"]
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


class _FirstBuildFails(_Counting):
    """A counting engine whose first build exits 1, as joern-parse does out of memory; the frontend retry builds."""

    def __call__(self, command, **kwargs):
        if self.builds == 0 and not any(str(part).endswith(".sc") for part in command):
            self.builds += 1
            self.invocations += 1
            self.commands.append([str(part) for part in command])
            return subprocess.CompletedProcess(args=command, returncode=1, stdout="", stderr="java.lang.OutOfMemoryError")
        return super().__call__(command, **kwargs)


class _DropsAFile(_Counting):
    """A counting engine whose build exits 0 and says it dropped a file, as php2cpg does when a batch interleaves."""

    def __call__(self, command, **kwargs):
        done = super().__call__(command, **kwargs)
        if any(str(part).endswith(".sc") for part in command):
            return done
        warning = "WARN  AstCreationPass   Failed to process '/case/other.py'\n"
        return subprocess.CompletedProcess(args=done.args, returncode=done.returncode, stdout=warning, stderr="")


@pytest.mark.parametrize("unclean", ["retried-build", "dropped-file"])
def test_an_answer_over_engine_work_that_was_not_clean_is_failed_and_never_stored(tmp_path, monkeypatch, caplog, unclean):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)  # the frontend a failed joern-parse build is retried with
    root, change = _cached_tree(tmp_path, text=TWO_HANDLERS, extra={"other.py": "x = 1\n"})
    store = FileStore(tmp_path / "store")
    for _ in range(2):
        engine = {"retried-build": _FirstBuildFails, "dropped-file": _DropsAFile}[unclean](taint=[_FLOW], methods=("download", "remove"))
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=cpg_backend.__name__):
            # Two subjects of one change: the second row's own questions are clean, and it stands on the same build.
            rows = _run(monkeypatch, store, root, change, [("app.py", 1), ("app.py", 6)], engine)
        # The instrument: the build did go the unclean way, once, and both rows were computed over that graph.
        if unclean == "retried-build":
            assert engine.builds == 2 and "after joern-parse failed" in caplog.text, caplog.text
        else:
            assert engine.builds == 1 and "could not parse 1 file(s)" in caplog.text, caplog.text
        assert engine.queries.count("dominance") == 2
        reason = {"retried-build": "engine_recovered", "dropped-file": "graph_incomplete"}[unclean]
        for row in rows:
            assert row["provenance.joern.ok"] is False, row
            assert row["provenance.joern.reason"].startswith(f"{reason}: "), row
            assert row["feature.joern.flows"] == row["feature.joern.dominance"] == "engine work degraded"
            assert row["provenance.joern.bytes_read"] > 0
            assert row["provenance.joern.exit_status"] == 0
            assert isinstance(row["provenance.joern.startup_seconds"], float)
            assert isinstance(row["provenance.joern.query_seconds"], float)
            assert row["provenance.joern.cache"] == "not_stored"
            assert row["provenance.joern.cache_key"]
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


def test_an_absent_engine_is_never_stored(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW]), probe="off")
    assert row["provenance.joern.reason"] == "engine_did_not_start"
    assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


def test_a_language_without_specs_has_no_key(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=GO_APP, name="tool.go")
    store = FileStore(tmp_path / "store")
    (row,) = _run(monkeypatch, store, root, change, [("tool.go", 1)], _Counting())
    assert row["provenance.joern.reason"] == "language_unsupported"
    assert row["provenance.joern.cache"] == "off_no_key"
    assert row["provenance.joern.cache_key"] is None
    assert not (tmp_path / "store").exists()


def test_no_path_is_a_result_and_comes_back_from_the_store(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    first_engine, second_engine = _Counting(), _Counting()
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], first_engine)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], second_engine)
    assert first_engine.invocations > 0 and second_engine.invocations == 0
    assert first["feature.joern.flows"] == "no source-to-sink path" and first["provenance.joern.ok"] is True
    assert first["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache"] == "hit"
    assert second["feature.joern.flows"] == "no source-to-sink path"
    assert second["feature.joern.dominance"] == []
    assert _features(second) == _features(first)


def _cache_key(store):
    parts = {
        "producer_version": shared.JOERN_VERSION,
        "census_contract_version": CENSUS_CONTRACT_VERSION,
        "repository": "fixture/app",
        "revision": "a" * 40,
        "subject": {"name": "download", "start": 1, "end": 4},
        "questions": [{"family": "path", "script": "taint"}],
        "code": {"cache.py": "a" * 64},
        "image_digest": _IMAGE_DIGEST.removeprefix("sha256:"),
        "joern_version": "joern-cli@fixture",
    }
    return _Key(store, "a" * 64, parts)


def _cacheable_row(**updates):
    row = {
        "feature.joern.flows": ["flow"],
        "feature.joern.dominance": [],
        "provenance.joern.ok": True,
        "provenance.joern.reason": None,
        "provenance.joern.bytes_read": 23,
        "provenance.joern.image_digest": _IMAGE_DIGEST,
        "provenance.joern.joern_version": "joern-cli@fixture",
        "provenance.joern.exit_status": 0,
        "provenance.joern.startup_seconds": 1.25,
        "provenance.joern.query_seconds": 0.5,
        "provenance.joern.input_proof_path": "app.py",
        "provenance.joern.input_proof_bytes": 23,
        "provenance.joern.graph_bytes": 4096,
        "provenance.joern.questions_started": 2,
        "provenance.joern.questions_answered": 2,
    }
    row.update(updates)
    return row


def _cache_entry(engine_updates=None):
    engine = {
        "bytes_read": 23,
        "image_digest": _IMAGE_DIGEST,
        "joern_version": "joern-cli@fixture",
        "exit_status": 0,
        "startup_seconds": 1.25,
        "query_seconds": 0.5,
        "input_proof_path": "app.py",
        "input_proof_bytes": 23,
        "graph_bytes": 4096,
        "questions_started": 2,
        "questions_answered": 2,
        "producer_version": shared.JOERN_VERSION,
        "census_contract_version": CENSUS_CONTRACT_VERSION,
    }
    if engine_updates:
        engine.update(engine_updates)
    return {
        "key": {
            "producer_version": shared.JOERN_VERSION,
            "census_contract_version": CENSUS_CONTRACT_VERSION,
            "image_digest": _IMAGE_DIGEST.removeprefix("sha256:"),
            "joern_version": "joern-cli@fixture",
        },
        "outcome": "result",
        "reason": None,
        "columns": {"flows": ["flow"], "dominance": []},
        "engine": engine,
    }


def test_a_stored_entry_keeps_original_evidence_but_a_hit_reports_no_current_engine_work(tmp_path):
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    key = _cache_key(store)
    slot = _CacheSlot("miss", key)
    cache_module._keep(slot, _cacheable_row(), clean=True)

    entry = json.loads(_entry_path(tmp_path, key.name).read_bytes())
    assert entry["engine"] == _cache_entry()["engine"]
    hit_slot = _CacheSlot("miss", key)
    hit = cache_module._cached_row(hit_slot, "app.py", Context(root, change))
    assert hit_slot.state == "hit" and hit is not None
    assert hit["feature.joern.flows"] == ["flow"]
    assert hit["provenance.joern.input_proof_path"] is None
    assert hit["provenance.joern.input_proof_bytes"] == 0
    assert hit["provenance.joern.graph_bytes"] == 0
    assert hit["provenance.joern.questions_started"] == 0
    assert hit["provenance.joern.questions_answered"] == 0


def test_a_fresh_store_uses_the_canonical_key_identity(tmp_path):
    store = FileStore(tmp_path / "store")
    key = _cache_key(store)
    key.parts["image_digest"] = _IMAGE_DIGEST.removeprefix("sha256:")
    key.parts["joern_version"] = None
    slot = _CacheSlot("miss", key)

    cache_module._keep(slot, _cacheable_row(**{"provenance.joern.joern_version": None}), clean=True)

    assert slot.state == "stored"
    entry = json.loads(_entry_path(tmp_path, key.name).read_bytes())
    assert entry["engine"]["image_digest"] == _IMAGE_DIGEST
    assert entry["engine"]["joern_version"] is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("input_proof_path", None),
        ("bytes_read", 22),
        ("input_proof_bytes", 0),
        ("graph_bytes", 0),
        ("questions_started", -1),
        ("questions_answered", 3),
        ("producer_version", "6"),
        ("census_contract_version", CENSUS_CONTRACT_VERSION + "-other"),
        ("image_digest", "sha256:" + "ef" * 32),
        ("joern_version", "joern-cli@other"),
    ],
)
def test_a_malformed_or_identity_mismatched_engine_record_is_unreadable(field, value):
    entry = _cache_entry({field: value})
    with pytest.raises(module.CacheEntryUnreadable):
        cache_module._stored(entry, "annotations/joern/fixture")


@pytest.mark.parametrize("missing", ["input_proof_path", "input_proof_bytes", "graph_bytes", "questions_started", "questions_answered"])
def test_a_partial_engine_evidence_record_is_unreadable(missing):
    entry = _cache_entry()
    del entry["engine"][missing]
    with pytest.raises(module.CacheEntryUnreadable):
        cache_module._stored(entry, "annotations/joern/fixture")


def test_a_malformed_engine_record_is_a_visible_miss_not_a_hit(tmp_path):
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    key = _cache_key(store)
    entry = _cache_entry({"graph_bytes": 0})
    body = {name: value for name, value in entry.items() if name != "key"}
    cache_module._put_entry(store, module.JOERN_CACHE_PREFIX, key.name, "joern_annotation", key.parts, body)

    slot = _CacheSlot("miss", key)
    assert cache_module._cached_row(slot, "app.py", Context(root, change)) is None
    assert slot.state == "unreadable"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("code", {"cache.py": "b" * 64}),
        ("repository", "fixture/other"),
        ("questions", [{"family": "path", "script": "dominance"}]),
        ("subject", {"name": "remove", "start": 6, "end": 8}),
        ("image_digest", "sha256:" + "ef" * 32),
        ("producer_version", "6"),
        ("census_contract_version", CENSUS_CONTRACT_VERSION + "-other"),
    ],
    ids=["code", "context", "analysis", "scope", "image", "producer", "census"],
)
def test_an_entry_for_another_identity_is_a_visible_miss_not_a_hit(tmp_path, field, value):
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    key = _cache_key(store)
    other_parts = {**key.parts, field: value}
    engine_updates = {field: value} if field in {"image_digest", "producer_version", "census_contract_version"} else None
    entry = _cache_entry(engine_updates)
    body = {name: value for name, value in entry.items() if name != "key"}
    cache_module._put_entry(store, module.JOERN_CACHE_PREFIX, key.name, "joern_annotation", other_parts, body)

    slot = _CacheSlot("miss", key)
    assert cache_module._cached_row(slot, "app.py", Context(root, change)) is None
    assert slot.state == "unreadable"


@pytest.mark.parametrize(
    "updates",
    [
        {"provenance.joern.input_proof_path": None},
        {"provenance.joern.input_proof_bytes": 0},
        {"provenance.joern.graph_bytes": 0},
        {"provenance.joern.questions_started": 1, "provenance.joern.questions_answered": 2},
    ],
    ids=["missing-proof", "zero-proof", "zero-graph", "impossible-question-counts"],
)
def test_rejected_or_partial_evidence_is_never_stored_as_a_success(tmp_path, updates):
    store = FileStore(tmp_path / "store")
    slot = _CacheSlot("miss", _cache_key(store))
    cache_module._keep(slot, _cacheable_row(**updates), clean=True)
    assert slot.state == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


# ---- the model answer cache: request digest, sample index, model version ----

_MODEL = "deepseek-chat@2025-12-01"


def _request(mask=()):
    change = {"id": "fixture", "repo": "fixture/app", "base": "a" * 40, "head": "b" * 40, "kind": "ordinary"}
    return runner.input_digest(change, "program-1", mask)


def test_the_model_answer_key_separates_request_sample_and_model():
    base = module.answer_key(_request(), 0, _MODEL)
    assert base == module.answer_key(_request(), 0, _MODEL)
    assert len(base) == 64
    assert module.answer_key(_request(mask=("joern",)), 0, _MODEL) != base
    assert module.answer_key(_request(), 1, _MODEL) != base
    assert module.answer_key(_request(), 0, "deepseek-chat@2026-01-15") != base
    assert len({module.answer_key(_request(), sample, _MODEL) for sample in range(3)}) == 3


@pytest.mark.parametrize(
    ("request_digest", "sample", "model"),
    [
        ("abc", 0, _MODEL),
        ("A" * 64, 0, _MODEL),
        ("a" * 64, -1, _MODEL),
        ("a" * 64, True, _MODEL),
        ("a" * 64, "0", _MODEL),
        ("a" * 64, 0, " "),
    ],
    ids=["short-digest", "upper-case-digest", "negative-sample", "bool-sample", "text-sample", "blank-model"],
)
def test_the_model_answer_key_refuses_a_malformed_part(request_digest, sample, model):
    with pytest.raises(ValueError):
        module.answer_key(request_digest, sample, model)


def test_a_model_answer_round_trips_through_the_store(tmp_path):
    store = FileStore(tmp_path / "store")
    answer = {"findings": [{"path": "app.py", "line": 6, "family": "path"}], "raw": "path traversal at app.py:6"}
    assert module.get_answer(store, _request(), 0, _MODEL) is None
    name = module.put_answer(store, _request(), 0, _MODEL, answer)
    assert name == module.answer_key(_request(), 0, _MODEL)
    assert store.blob_names(module.ANSWER_CACHE_PREFIX) == [name]
    assert module.get_answer(store, _request(), 0, _MODEL) == answer
    # Another sample, model version or request is another entry.
    assert module.get_answer(store, _request(), 1, _MODEL) is None
    assert module.get_answer(store, _request(), 0, "deepseek-chat@2026-01-15") is None
    assert module.get_answer(store, _request(mask=("joern",)), 0, _MODEL) is None


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        json.dumps({"content": "[]", "model": "deepseek-chat", "usage": {}}).encode("utf-8"),
        json.dumps({"kind": "hunt_answer", "key": {"request": "0" * 64, "sample": 0, "model_version": _MODEL}, "answer": {}}).encode(),
    ],
    ids=["not-json", "foreign-response", "another-key"],
)
def test_an_unreadable_model_answer_fails_loudly(tmp_path, payload):
    store = FileStore(tmp_path / "store")
    store.put_blob(module.ANSWER_CACHE_PREFIX, payload, name=module.answer_key(_request(), 0, _MODEL))
    with pytest.raises(module.CacheEntryUnreadable, match=module.answer_key(_request(), 0, _MODEL)):
        module.get_answer(store, _request(), 0, _MODEL)

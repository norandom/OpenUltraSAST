"""The cache reads nothing it cannot vouch for: unreadable entries and the states that turn it off."""

import json
import logging
import subprocess

import pytest
from hunt_annotations_fixtures import (
    _DOMINANCE_ROWS,
    _FLOW,
    _HELPER,
    _IMAGE_DIGEST,
    PY_APP,
    _cached_tree,
    _Counting,
    _entry_path,
    _features,
    _git_in,
    _run,
)

from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, cache_key, commit_export, engine_edge, shared
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore


def _replaced(entry, **changes):
    return json.dumps({**entry, **changes}).encode("utf-8")


_CORRUPTIONS = {
    "not-json": lambda entry: b'{"kind": "joern_annotation", "columns": ',
    "not-utf8": lambda entry: b"\xff\xfe\x00 not text",
    "foreign-shape": lambda entry: json.dumps({"content": "[]", "model": "deepseek-chat", "usage": {}}).encode("utf-8"),
    "another-key": lambda entry: _replaced(entry, key={**entry["key"], "path": "copy.py"}),
    "failure-as-result": lambda entry: _replaced(entry, columns={"flows": "engine did not start", "dominance": "engine did not start"}),
    "missing-column": lambda entry: _replaced(entry, columns={"flows": entry["columns"]["flows"]}),
    "failed-engine-run": lambda entry: _replaced(entry, engine={**entry["engine"], "exit_status": 1}),
    "zero-bytes-run": lambda entry: _replaced(entry, engine={**entry["engine"], "bytes_read": 0}),
    "no-outcome": lambda entry: json.dumps({name: value for name, value in entry.items() if name != "outcome"}).encode("utf-8"),
    "another-outcome": lambda entry: _replaced(entry, outcome="partial"),
    "result-with-a-reason": lambda entry: _replaced(entry, reason="dominance_function_unresolved"),
    "failure-with-a-result": lambda entry: _replaced(entry, outcome="failure", reason="dominance_function_unresolved"),
    "failure-without-a-reason": lambda entry: _replaced(
        entry, outcome="failure", reason=None, columns={"flows": "engine did not start", "dominance": "engine did not start"}
    ),
    "failure-off-the-list": lambda entry: _replaced(
        entry, outcome="failure", reason="engine_timeout", columns={"flows": "engine timed out", "dominance": "engine timed out"}
    ),
    "failure-from-a-failed-run": lambda entry: _replaced(
        entry,
        outcome="failure",
        reason="dominance_function_unresolved",
        columns={"flows": "function not found in graph", "dominance": "function not found in graph"},
        engine={**entry["engine"], "exit_status": 1},
    ),
}


@pytest.mark.parametrize("corruption", sorted(_CORRUPTIONS))
def test_a_corrupted_or_foreign_entry_is_a_miss_never_a_result(tmp_path, monkeypatch, caplog, corruption):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    key = first["provenance.joern.cache_key"]
    stored = _entry_path(tmp_path, key)
    corrupted = _CORRUPTIONS[corruption](json.loads(stored.read_bytes()))
    stored.write_bytes(corrupted)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    with caplog.at_level(logging.WARNING, logger=module.__name__):
        (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "an unreadable entry must not stand in for a result"
    assert second["provenance.joern.cache"] == "unreadable"
    assert second["provenance.joern.cache_key"] == key
    assert second["provenance.joern.ok"] is True, second
    assert _features(second) == _features(first)
    assert key in caplog.text
    # The entry is neither replaced nor hidden: it stays, named in the warning, for a person to remove.
    assert stored.read_bytes() == corrupted


@pytest.mark.parametrize(
    "reason",
    [
        "engine_timeout",
        "engine_exit_1",
        "engine_did_not_start",
        "engine_build_refused: the php interpreter cannot read /case/a.php",
        "source_unreadable: git exited 128",
        "no_source_bytes",
        "language_unsupported",
        "ValueError",
    ],
    ids=["timeout", "exit", "did-not-start", "build-refused", "source-unreadable", "no-source-bytes", "language", "exception"],
)
def test_a_stored_failure_whose_reason_is_off_the_list_is_unreadable(tmp_path, monkeypatch, caplog, reason):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], methods=("other",)))
    key = first["provenance.joern.cache_key"]
    stored = _entry_path(tmp_path, key)
    # The entry stays whole and self-consistent: only the reason, and the statement it maps to, change.
    statement = shared._cause_statement(reason)
    corrupted = _replaced(json.loads(stored.read_bytes()), reason=reason, columns={"flows": statement, "dominance": statement})
    stored.write_bytes(corrupted)
    engine = _Counting(taint=[_FLOW], methods=("other",))
    with caplog.at_level(logging.WARNING, logger=module.__name__):
        (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a failure off the list must not stand in for the engine's answer"
    assert second["provenance.joern.cache"] == "unreadable"
    assert second["provenance.joern.reason"] == "dominance_function_unresolved"
    assert key in caplog.text
    assert stored.read_bytes() == corrupted


@pytest.mark.parametrize("value", [None, "", "openultrasast:dev", "sha256:abc"], ids=["unset", "empty", "a-tag", "not-a-digest"])
def test_without_an_image_digest_nothing_is_cached(tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(module.JOERN_IMAGE_ENV, raising=False)
    else:
        monkeypatch.setenv(module.JOERN_IMAGE_ENV, value)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    for _ in range(2):
        engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
        (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
        assert engine.invocations > 0
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.cache"] == "off_no_image_digest"
        assert row["provenance.joern.cache_key"] is None
    assert not (tmp_path / "store").exists()


class _EndpointDown(RuntimeError):
    """What an S3 SDK raises for an unreachable endpoint: not a MemoryStoreError, not an OSError."""


@pytest.mark.parametrize("call", ["get_blob", "put_blob"])
def test_a_store_that_fails_never_fails_the_row(tmp_path, monkeypatch, caplog, call):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")

    def down(*args, **kwargs):
        raise _EndpointDown("could not connect to the endpoint URL")

    monkeypatch.setattr(store, call, down)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    with caplog.at_level(logging.WARNING, logger=module.__name__):
        (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0
    assert row["provenance.joern.ok"] is True, row
    assert isinstance(row["feature.joern.flows"], list) and row["feature.joern.flows"]
    assert row["provenance.joern.cache"] == "store_error"
    assert row["provenance.joern.cache_key"] in caplog.text


def test_an_image_digest_is_keyed_by_its_content(tmp_path, monkeypatch):
    # Docker prints `sha256:<hex>` for an image id, podman the bare hex, a pinned reference `<name>@sha256:<hex>`.
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW]))
    for spelling in ("cd" * 32, "registry.test:5000/openultrasast@" + _IMAGE_DIGEST):
        monkeypatch.setenv(module.JOERN_IMAGE_ENV, spelling)
        engine = _Counting(taint=[_FLOW])
        (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
        assert engine.invocations == 0 and row["provenance.joern.cache"] == "hit", spelling
        assert row["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]


def test_without_a_store_nothing_is_cached(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    monkeypatch.setattr(engine_edge, "_engine_call", _Counting(taint=[_FLOW]))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    row = JOERN.compute(root, change, "app.py", 4, Context(root, change))
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_no_store"
    assert row["provenance.joern.cache_key"] is None


def test_without_a_repository_identity_nothing_is_cached(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, origin="")
    store = FileStore(tmp_path / "store")
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW]))
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_no_repository"
    assert row["provenance.joern.cache_key"] is None
    assert not (tmp_path / "store").exists()


# Each leaves the asked function's own lines, spans and revision as they were, so its key would not change.
_DIRT = {
    "tracked-file-modified": lambda root: (root / "helper.py").write_text("def helper(name):\n    return name\n"),
    "asked-file-modified-outside-the-function": lambda root: (root / "app.py").write_text(PY_APP + "\nLIMIT = 1\n"),
    "untracked-file-added": lambda root: (root / "extra.py").write_text("def sanitize(name):\n    return name\n"),
}


def _recording_blob_calls(monkeypatch, store):
    """Record every blob call the producer makes on `store` from now on."""
    calls = []
    for call in ("get_blob", "put_blob"):
        real = getattr(store, call)

        def recorded(*args, _call=call, _real=real, **kwargs):
            calls.append(_call)
            return _real(*args, **kwargs)

        monkeypatch.setattr(store, call, recorded)
    return calls


@pytest.mark.parametrize("dirt", sorted(_DIRT))
def test_a_checkout_that_differs_from_its_commit_turns_the_cache_off(tmp_path, monkeypatch, dirt):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"helper.py": _HELPER})
    store = FileStore(tmp_path / "store")
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert first["provenance.joern.cache"] == "stored", first
    kept = store.blob_names(module.JOERN_CACHE_PREFIX)
    _DIRT[dirt](root)
    assert _git_in(root, "status", "--porcelain", "--untracked-files=all"), "the fixture must leave the checkout dirty"
    calls = _recording_blob_calls(monkeypatch, store)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a dirty checkout must never be answered from the store"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "off_dirty_tree"
    assert second["provenance.joern.cache_key"] is None
    assert calls == [], "a dirty checkout reads nothing from the store and writes nothing to it"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == kept


@pytest.mark.parametrize("failure", ["exit-128", "timeout"])
def test_a_git_status_that_fails_turns_the_cache_off(tmp_path, monkeypatch, failure):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert first["provenance.joern.cache"] == "stored", first
    real_run = subprocess.run
    asked = []

    def run(command, *args, **kwargs):
        if isinstance(command, (list, tuple)) and "status" in [str(part) for part in command]:
            asked.append([str(part) for part in command])
            if failure == "timeout":
                raise subprocess.TimeoutExpired(cmd=command, timeout=60)
            return subprocess.CompletedProcess(args=command, returncode=128, stdout="", stderr="fatal: index file corrupt")
        return real_run(command, *args, **kwargs)

    monkeypatch.setattr(commit_export.subprocess, "run", run)
    calls = _recording_blob_calls(monkeypatch, store)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert asked, "the producer never asked git whether the checkout is clean"
    assert engine.invocations > 0, "a checkout git cannot vouch for must never be answered from the store"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "off_dirty_tree"
    assert second["provenance.joern.cache_key"] is None
    assert calls == []


def test_without_a_utf8_locale_nothing_is_cached(tmp_path, monkeypatch):
    # The instrument: the probe answers in-process, and can say yes and no.
    assert cache_key._locale_available("C.UTF-8") is True
    assert cache_key._locale_available("xx_XX.ousast-absent") is False
    assert cache_key._has_utf8_locale() is True
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    monkeypatch.setattr(cache_key, "_has_utf8_locale", lambda: False)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    calls = _recording_blob_calls(monkeypatch, store)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_no_utf8_locale"
    assert row["provenance.joern.cache_key"] is None
    assert calls == [], "without the pinned locale nothing is read from the store or written to it"

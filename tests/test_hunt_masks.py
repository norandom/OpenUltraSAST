"""The two annotation inputs and the three masks of E1 (task 2.4, Requirement 2.7).

The arms of E1 are masks over one stored table (design.md, "System Flows"): A drops `trace` and `joern`, B drops
`joern`, C drops `trace`. The annotation bytes are computed once and stored once; a mask only hides inputs when the
hunter's inputs are rendered, so an arm that shows an annotation shows the bytes every other arm showing it shows.
No engine and no model run here: the scripted engine stands at the process edge, the scripted model answers.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import textwrap

import pytest
from hunt_annotations_fixtures import _DOMINANCE_ROWS, _FLOW, _IMAGE_DIGEST, _cached_tree, _Counting, _stub_python_frontends

from openultrasast.hunt import producers as producers_module
from openultrasast.hunt.annotations import JOERN, JOERN_IMAGE_ENV, TRACE, engine_edge, joern_producer
from openultrasast.hunt.producers import compute_rows
from openultrasast.hunt.table import FEATURE_COLUMNS, FEATURE_NAMES, JOERN_EVIDENCE_NAMES, PROVENANCE_COLUMNS, FeatureTable
from openultrasast.memory import FileStore

dspy = pytest.importorskip("dspy")
from dspy.utils import DummyLM  # noqa: E402

from openultrasast.hunt import program as hp  # noqa: E402
from openultrasast.hunt import runner  # noqa: E402

# design.md, "System Flows", the table of the three masks: the producers each arm drops.
ARMS = {"A": ("trace", "joern"), "B": ("joern",), "C": ("trace",)}
ABSENT = {"A": {"trace", "engine_flows"}, "B": {"engine_flows"}, "C": {"trace"}}
INPUT_NAMES = [name for name, _, _ in hp.INPUTS]

# A Jenkins route the prover traces (tests/test_hunt_annotations_trace.py, ROUTE), beside the Python
# download handler the scripted engine answers about. The scripted engine's census lists only app.py, so the
# joern row of the Java file is a failure with its cause statement (the graph does not hold the file).
ROUTE = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
}
"""
JOERN_MARKER = "joern-marker"
_MARKED_FLOW = {**_FLOW, "source": f'request.args.get("{JOERN_MARKER}")'}


def _tree(tmp_path):
    root, change = _cached_tree(tmp_path, extra={"Fixture.java": ROUTE})
    change["case_id"] = "fixture-1"
    change["files"] = [{"path": "app.py", "head_lines": [[4, 6]]}, {"path": "Fixture.java", "head_lines": [[1, 6]]}]
    return root, change


def _engine(root, monkeypatch, engine):
    _stub_python_frontends(root, monkeypatch)
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    return engine


def _texts(root, change):
    return {file["path"]: (root / file["path"]).read_text().splitlines() for file in change["files"]}


def _by_path(rows):
    return {row["path"]: row for row in rows}


def _computed(tmp_path, monkeypatch):
    """The rows of the fixture change, computed once by every registered producer, the joern producer with a store."""
    monkeypatch.setenv(JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _tree(tmp_path)
    engine = _engine(root, monkeypatch, _Counting(taint=[_MARKED_FLOW], dominance=_DOMINANCE_ROWS))
    rows = compute_rows(root, change, producers_module.with_joern_cache(FileStore(tmp_path / "store")))
    by_path = _by_path(rows)
    # The instrument first: the engine was started and answered, the prover read the Java file and traced it.
    assert engine.invocations > 0
    python, java = by_path["app.py"], by_path["Fixture.java"]
    assert python["provenance.joern.ok"] is True and python["provenance.joern.bytes_read"] > 0, python
    assert python["provenance.joern.exit_status"] == 0 and python["provenance.joern.cache"] == "stored"
    assert JOERN_MARKER in python["feature.joern.flows"][0]
    assert java["provenance.trace.ok"] is True and java["provenance.trace.bytes_read"] > 0
    assert isinstance(java["feature.trace.trace"], list) and java["feature.trace.trace"][0]
    assert java["provenance.joern.ok"] is False and java["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert java["feature.joern.flows"] == java["feature.joern.dominance"] == "function not found in graph"
    return root, change, rows


# ---- the column lists agree with what the producers emit ----


def _table_columns(producer):
    return {c for c in FEATURE_COLUMNS + PROVENANCE_COLUMNS if c.split(".")[1] == producer}


def test_the_registered_producers_are_the_four_and_the_two_annotations():
    assert [p.name for p in producers_module.PRODUCERS] == ["diff", "source", "semantic", "taxonomy", "trace", "joern"]
    assert list(FEATURE_NAMES) == [p.name for p in producers_module.PRODUCERS]
    registered = {p.name: p for p in producers_module.PRODUCERS}
    assert registered["trace"] is TRACE and registered["joern"] is JOERN


def test_every_column_a_producer_emits_is_a_table_column_and_no_other(tmp_path):
    cached = joern_producer(FileStore(tmp_path / "store"))
    for producer in (*producers_module.PRODUCERS, cached):
        assert set(producer.columns) == _table_columns(producer.name), producer.name
    emitted = {column for producer in producers_module.PRODUCERS for column in producer.columns}
    assert emitted == set(FEATURE_COLUMNS + PROVENANCE_COLUMNS)


def test_rows_as_emitted_round_trip_through_the_table(tmp_path, monkeypatch):
    root, change, rows = _computed(tmp_path, monkeypatch)
    # The same rows again: the joern rows are hits now, and a hit row starts no engine.
    engine = _engine(root, monkeypatch, _Counting(taint=[_MARKED_FLOW], dominance=_DOMINANCE_ROWS))
    again = compute_rows(root, change, producers_module.with_joern_cache(FileStore(tmp_path / "store")))
    assert engine.invocations == 0 and _by_path(again)["app.py"]["provenance.joern.cache"] == "hit"
    # A failed run: the engine exits nonzero, the annotation is failed with its cause statement.
    _engine(root, monkeypatch, _Counting(taint=[_MARKED_FLOW], dominance=_DOMINANCE_ROWS, exit_code=3))
    failed = compute_rows(root, change)
    assert _by_path(failed)["app.py"]["provenance.joern.ok"] is False
    assert _by_path(failed)["app.py"]["feature.joern.flows"] == "engine did not start"
    for produced in (rows, again, failed):
        for row in produced:
            for producer in producers_module.PRODUCERS:
                emitted = {column for column in row if column.split(".")[1:2] == [producer.name]}
                assert emitted == set(producer.columns), (producer.name, emitted ^ set(producer.columns))
        path = tmp_path / "table.jsonl"
        FeatureTable(produced).write_jsonl(path)
        stored = FeatureTable.read_jsonl(path)
        assert stored.rows == produced
        assert stored.digest() == FeatureTable(produced).digest()


def test_the_table_still_refuses_a_column_no_producer_emits():
    row = {"change_id": "c", "path": "app.py", "line": 1, "feature.joern.flows": "no source-to-sink path"}
    row.update(
        {
            column: None
            for column in _table_columns("joern")
            if column.startswith("provenance.") and column.rsplit(".", 1)[1] not in JOERN_EVIDENCE_NAMES
        }
    )
    row["provenance.joern.version"] = "6"
    FeatureTable([row])
    for extra in ("provenance.joern.secret", "feature.joern.typo", "provenance.trace.cache", "provenance.diff.runtime_seconds"):
        with pytest.raises(ValueError, match="unknown"):
            FeatureTable([{**row, extra: 1}])
    missing = dict(row)
    del missing["provenance.joern.cache_key"]
    with pytest.raises(ValueError, match="provenance"):
        FeatureTable([missing])


# ---- one stored table, three masks ----


def test_one_stored_table_gives_every_arm_the_same_bytes_and_hides_the_rest(tmp_path, monkeypatch):
    root, change, rows = _computed(tmp_path, monkeypatch)
    path = tmp_path / "table.jsonl"
    FeatureTable(rows).write_jsonl(path)
    stored = FeatureTable.read_jsonl(path)
    texts = _texts(root, change)
    full = hp.render_rows(change, stored.rows, texts)
    trace_text = _by_path(rows)["Fixture.java"]["feature.trace.trace"][0]
    assert trace_text in full["trace"] and JOERN_MARKER in full["engine_flows"]
    for arm, mask in ARMS.items():
        inputs = hp.render_rows(change, stored.rows, texts, mask=mask)
        # The table with the arm's columns dropped renders the same bytes as the whole table under the mask.
        assert hp.render_rows(change, stored.mask(mask).rows, texts, mask=mask) == inputs
        assert set(INPUT_NAMES) - set(inputs) == ABSENT[arm], arm
        for name, text in inputs.items():
            assert text.encode("utf-8") == full[name].encode("utf-8"), (arm, name)
        shown = "\n".join(inputs.values())
        labels = {re.match(r"(\w+)", line)[1] for line in shown.splitlines() if re.fullmatch(r"\w+( \d+)?:.*", line)}
        assert set(FEATURE_NAMES["trace"]) <= labels or "trace" in mask, arm
        assert set(FEATURE_NAMES["joern"]) <= labels or "joern" in mask, arm
        if "trace" in mask:
            assert trace_text not in shown and "feature.trace" not in shown
            assert not labels & set(FEATURE_NAMES["trace"]), arm
        if "joern" in mask:
            assert JOERN_MARKER not in shown and "feature.joern" not in shown
            assert not labels & set(FEATURE_NAMES["joern"]), arm


# ---- a run with each mask, and its record ----


@pytest.mark.parametrize("arm", sorted(ARMS))
def test_a_run_with_each_mask_records_the_inputs_present_and_absent(arm, tmp_path, monkeypatch):
    root, change = _tree(tmp_path)
    engine = _engine(root, monkeypatch, _Counting(taint=[_MARKED_FLOW], dominance=_DOMINANCE_ROWS))
    rendered = []

    def render(change, rows, texts, *, mask):
        inputs = hp.render_rows(change, rows, texts, mask=mask)
        rendered.append((rows, inputs))
        return inputs

    dspy.configure(lm=DummyLM([{"findings": "[]"}]), adapter=dspy.ChatAdapter())
    program = hp.HuntProgram(mask=ARMS[arm])
    manifest = tmp_path / "pool-fixture.toml"
    manifest.write_text("status = 'fixture'\n")
    out = tmp_path / "out"
    pid = hp.program_id(program, mask=program.mask)
    runner.run(manifest, {change["repo"]: str(root)}, out, program=program, program_id=pid, mask=ARMS[arm], render=render,
               load_changes=lambda _manifest, _slice: [change])  # fmt: skip
    record = json.loads(runner.record_path(out, change["id"]).read_text())
    # The instrument first: the run read the changed files, and both annotations were computed for the table.
    assert record["status"] == "hunt_covered" and record["instrument"]["hook_bytes_read"] > 0, record
    ((rows, inputs),) = rendered
    assert engine.invocations > 0 and _by_path(rows)["app.py"]["provenance.joern.ok"] is True
    assert isinstance(_by_path(rows)["Fixture.java"]["feature.trace.trace"], list)
    assert record["mask"] == sorted(ARMS[arm])
    assert record["inputs_present"] == sorted(inputs)
    assert set(INPUT_NAMES) - set(record["inputs_present"]) == ABSENT[arm]
    assert set(record["inputs_present"]) == set(INPUT_NAMES) - ABSENT[arm]


# ---- a failure is said, an empty answer is a result ----


def _row(function, **columns):
    row = {"change_id": "c", "repo": "r", "head": "h", "path": "app.py", "line": 1, "kind": "ordinary", "fold": None}
    row["feature.source.function"] = function
    return {**row, **_provenance("source", True), **columns}


def _provenance(producer, ok, reason=None):
    names = sorted(c.rsplit(".", 1)[1] for c in _table_columns(producer) if c.startswith("provenance."))
    if producer == "joern":
        names = [name for name in names if name not in JOERN_EVIDENCE_NAMES]
    values = dict.fromkeys(names)
    values.update(ok=ok, reason=reason, version="6" if producer == "joern" else "1", bytes_read=10)
    return {f"provenance.{producer}.{name}": value for name, value in values.items()}


def test_a_failed_annotation_is_said_and_an_empty_one_is_a_result():
    rows = [
        _row(
            "empty",
            **{"feature.joern.flows": "no source-to-sink path", "feature.joern.dominance": []},
            **_provenance("joern", True),
            **{"feature.trace.trace": "no entry recognised"},
            **_provenance("trace", True),
        ),
        _row(
            "failed",
            **{"feature.joern.flows": "engine did not start", "feature.joern.dominance": "engine did not start"},
            **_provenance("joern", False, "engine_did_not_start"),
            **{"feature.trace.trace": None},
            **_provenance("trace", False, "head_mismatch"),
        ),
    ]
    table = FeatureTable(rows)
    inputs = hp.render_rows({}, table.rows, {})
    assert inputs["engine_flows"] == (
        "# app.py::empty\nflows: no source-to-sink path\ndominance: none\n\n# app.py::failed\nannotation failed: engine did not start"
    )
    assert inputs["trace"] == "# app.py::empty\ntrace: no entry recognised\n\n# app.py::failed\nannotation failed: head_mismatch"
    # Rows computed without the annotation producers: the input says so, not "(none)".
    plain = [_row("plain")]
    assert hp.render_rows({}, plain, {})["trace"] == "(not computed)"
    assert hp.render_rows({}, plain, {})["engine_flows"] == "(not computed)"
    # Only a mask that excludes the producer removes the statement.
    for arm, mask in ARMS.items():
        shown = "\n".join(hp.render_rows({}, table.rows, {}, mask=mask).values())
        assert ("annotation failed: head_mismatch" in shown) is ("trace" not in mask), arm
        assert ("annotation failed: engine did not start" in shown) is ("joern" not in mask), arm


def test_trace_texts_are_numbered_in_their_order():
    row = _row("f", **{"feature.trace.trace": ["entry a\nhop 1", "entry b"]}, **_provenance("trace", True))
    assert hp.render_rows({}, [row], {})["trace"] == "# app.py::f\ntrace 1:\nentry a\nhop 1\ntrace 2:\nentry b"


# ---- the registered joern producer has no store; a run that wants the cache selects it ----


def test_registering_the_producers_opens_no_store(tmp_path):
    never = tmp_path / "never"
    script = textwrap.dedent(
        """
        import openultrasast.memory as memory

        def refuse(*args, **kwargs):
            raise AssertionError("a store was opened")

        memory.open_store = refuse
        memory.FileStore.__init__ = refuse
        memory.S3Store.__init__ = refuse
        from openultrasast.hunt import producers

        print(",".join(producer.name for producer in producers.PRODUCERS))
        """
    )
    env = {**os.environ, "OUSAST_MEMORY": f"file://{never}"}
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, env=env, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "diff,source,semantic,taxonomy,trace,joern"
    assert not never.exists()


def test_a_run_selects_the_cached_joern_producer_by_passing_a_store(tmp_path, monkeypatch):
    root, change, rows = _computed(tmp_path, monkeypatch)
    store = FileStore(tmp_path / "store")
    selected = producers_module.with_joern_cache(store)
    assert [p.name for p in selected] == [p.name for p in producers_module.PRODUCERS]
    assert all(a is b for a, b in zip(selected[:-1], producers_module.PRODUCERS[:-1], strict=True))
    assert selected[-1] is not JOERN
    engine = _engine(root, monkeypatch, _Counting(taint=[_MARKED_FLOW], dominance=_DOMINANCE_ROWS))
    again = compute_rows(root, change, selected)
    assert engine.invocations == 0
    assert {row["provenance.joern.cache"] for row in again} == {"hit"}
    assert _feature_bytes(again) == _feature_bytes(rows)
    # The registered producer has no store: the same rows by the default producers read and write nothing.
    stored = store.blob_names("annotations/joern")
    plain = compute_rows(root, change)
    assert {row["provenance.joern.cache"] for row in plain} == {"off_no_store"}
    assert engine.invocations > 0 and store.blob_names("annotations/joern") == stored
    assert _feature_bytes(plain) == _feature_bytes(rows)


def _feature_bytes(rows):
    return json.dumps([{k: v for k, v in row.items() if k.startswith("feature.")} for row in rows], sort_keys=True).encode("utf-8")

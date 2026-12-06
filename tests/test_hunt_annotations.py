"""The trace producer and the joern producer: ordered text, or one cause from a closed list."""

import dataclasses
import errno
import gc
import hashlib
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from openultrasast.cpg import backend as cpg_backend
from openultrasast.cpg.backend import BEGIN, END
from openultrasast.hunt import annotations as module
from openultrasast.hunt import runner
from openultrasast.hunt.annotations import JOERN, JOERN_CAUSES, TRACE, TRACE_CAUSES
from openultrasast.hunt.producers import Context
from openultrasast.hunt.prover import Coverage, ProverResult
from openultrasast.memory import FileStore


def repository(tmp_path, text, extra=None, lines=None, name="Fixture.java"):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    (tmp_path / name).write_text("class Plain {}\n")
    git("add", name)
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / name).write_text(text)
    for path, value in (extra or {}).items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(value)
        git("add", path)
    git("add", name)
    git("commit", "-qm", "head")
    change = dict(
        id="fixture",
        repo="fixture/app",
        kind="ordinary",
        base=base,
        head=git("rev-parse", "HEAD"),
        files=[{"path": name, "head_lines": lines or [[1, len(text.splitlines())]]}],
    )
    return tmp_path, change


ROUTE = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
}"""

HANDLER = """class X extends Descriptor<Thing> {
 public Object doCheckValue(@QueryParameter String value, @AncestorInPath Item item) {
  return 1;
 }
}"""

MIXED = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  return CredentialsProvider.lookupCredentials(Thing.class);
 }
 public Object run() { return lookupCredentials(); }
}"""

CALLEE = """class X extends Descriptor<Thing> {
 public Object doTestConnection() {
  Jenkins.get().checkPermission(Jenkins.ADMINISTER);
  Object result = Helper.readSecret();
  return result;
 }
}"""

HELPER = "class Helper { public static Object readSecret() { return lookupCredentials(); } }"


def _stub_result(degradations):
    def stub(*args, **kwargs):
        return ProverResult((), Coverage({}, {}, 0, 0, 0, 0, 0, {}), tuple(degradations), ())

    return stub


def test_known_trace_yields_nonzero_bytes_with_provenance(tmp_path):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    traces = row["feature.trace.trace"]
    assert isinstance(traces, list) and len(traces) == 1
    assert len(traces[0].encode("utf-8")) > 0
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.reason"] is None
    assert row["provenance.trace.version"] == "1"
    assert row["provenance.trace.bytes_read"] > 0
    assert row["provenance.trace.runtime_seconds"] >= 0


def test_trace_text_is_ordered_and_complete(tmp_path):
    root, change = repository(tmp_path, HANDLER, lines=[[2, 4]])
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    (text,) = row["feature.trace.trace"]
    lines = text.splitlines()
    assert "entry route boundary http_request access unknown" in lines
    assert "parameter value" in lines
    assert "parameter item" in lines
    assert "hop 1 doCheckValue call line none" in lines
    assert "operation privileged_action stapler-handler line 2" in lines
    assert "  argument value origin request_input" in lines
    assert "  argument item origin request_input" in lines
    assert "requires path_guard" in lines
    assert "dominating none" in lines
    assert "missing path_guard" in lines
    positions = [
        lines.index("entry route boundary http_request access unknown"),
        lines.index("parameter value"),
        lines.index("hop 1 doCheckValue call line none"),
        lines.index("operation privileged_action stapler-handler line 2"),
        lines.index("requires path_guard"),
        lines.index("dominating none"),
        lines.index("missing path_guard"),
    ]
    assert positions == sorted(positions)


def test_guards_before_the_call_are_rendered(tmp_path):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    (text,) = row["feature.trace.trace"]
    lines = text.splitlines()
    assert "hop 1 doTestConnection call line none" in lines
    assert "  guard path_guard scope statement line 3 relation all_paths effect throws" in lines
    assert "operation protected_read jenkins-credentials-read line 4" in lines
    assert "  argument Thing.class origin unknown" in lines
    assert "requires path_guard, ownership_check, identity_constraint" in lines
    assert "dominating path_guard" in lines
    assert "missing none" in lines


def test_operation_or_hop_in_the_changed_function_selects_the_trace(tmp_path):
    root, change = repository(tmp_path, CALLEE, extra={"Helper.java": HELPER}, lines=[[2, 6]])
    ctx = Context(root, change)
    caller = TRACE.compute(root, change, "Fixture.java", 2, ctx)
    (text,) = caller["feature.trace.trace"]
    lines = text.splitlines()
    assert "hop 1 doTestConnection call line 4" in lines
    assert "hop 2 readSecret call line none" in lines
    assert any(line.startswith("operation protected_read ") for line in lines)
    callee = TRACE.compute(root, change, "Helper.java", 1, ctx)
    assert callee["feature.trace.trace"] == caller["feature.trace.trace"]


def test_unrecognised_function_is_to_be_read(tmp_path):
    root, change = repository(tmp_path, MIXED, lines=[[2, 5]])
    ctx = Context(root, change)
    route = TRACE.compute(root, change, "Fixture.java", 2, ctx)
    assert isinstance(route["feature.trace.trace"], list) and route["feature.trace.trace"]
    plain = TRACE.compute(root, change, "Fixture.java", 5, ctx)
    assert plain["feature.trace.trace"] == "to be read"
    assert plain["provenance.trace.ok"] is True
    assert plain["provenance.trace.bytes_read"] > 0


@pytest.mark.parametrize(
    "reason,cause",
    [
        ("language_unsupported", "language not supported"),
        ("no_facts", "language not supported"),
        ("framework_unrecognised", "no entry recognised"),
    ],
)
def test_causes_are_taken_from_location_degradations(tmp_path, monkeypatch, reason, cause):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    monkeypatch.setattr(module, "prove_change", _stub_result(({"path": "Fixture.java", "reason": reason},)))
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == cause
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.bytes_read"] > 0


def test_cause_of_another_location_is_not_taken(tmp_path, monkeypatch):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    degradation = {"path": "Other.java", "reason": "framework_unrecognised"}
    monkeypatch.setattr(module, "prove_change", _stub_result((degradation,)))
    row = TRACE.compute(root, change, "Fixture.java", 2, Context(root, change))
    assert row["feature.trace.trace"] == "to be read"
    assert row["provenance.trace.ok"] is True


def test_zero_source_bytes_marks_the_annotation_failed(tmp_path):
    root, change = repository(tmp_path, "", lines=[[1, 1]], name="Empty.java")
    row = TRACE.compute(root, change, "Empty.java", 1, Context(root, change))
    assert row["provenance.trace.ok"] is False
    assert row["provenance.trace.reason"] == "empty_source"
    assert row["provenance.trace.bytes_read"] == 0
    assert row["feature.trace.trace"] is None


def test_prove_change_runs_once_per_change(tmp_path, monkeypatch):
    root, change = repository(tmp_path, MIXED, lines=[[2, 5]])
    real = module.prove_change
    calls = []

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(module, "prove_change", counting)
    ctx = Context(root, change)
    first = TRACE.compute(root, change, "Fixture.java", 2, ctx)
    second = TRACE.compute(root, change, "Fixture.java", 5, ctx)
    assert calls == [1]
    assert isinstance(first["feature.trace.trace"], list)
    assert second["feature.trace.trace"] == "to be read"


def test_revision_coordinates_still_prove(tmp_path):
    root, change = repository(tmp_path, ROUTE, lines=[[2, 5]])
    coordinates = {key: change[key] for key in ("base", "head")}
    row = TRACE.compute(root, coordinates, "Fixture.java", 2, Context(root, coordinates))
    assert isinstance(row["feature.trace.trace"], list) and row["feature.trace.trace"]
    assert row["provenance.trace.ok"] is True
    assert row["provenance.trace.bytes_read"] > 0


def test_closed_cause_list_matches_the_design():
    assert TRACE_CAUSES == ("no entry recognised", "operation not recognised", "call unresolved", "language not supported")


# ---- the joern producer ----

PY_APP = """import os


def download(request):
    name = request.args.get("name")
    return open(os.path.join("/var/files", name)).read()
"""

TS_APP = """import * as fs from "fs";

export function readConfig(req: any, res: any): void {
  const name: string = req.query.name;
  const data: string = fs.readFileSync("/var/config/" + name, "utf8");
  res.send(data);
}
"""

TWO_HANDLERS = """def download(request):
    name = request.args.get("name")
    return open("/var/files/" + name).read()


def remove(request):
    name = request.args.get("name")
    return os.remove("/var/files/" + name)
"""

GO_APP = 'func download(request) {\n\tname := request.args["name"]\n\topen("/var/files/" + name)\n}\n'

_CENSUS = {"files": "1", "methods": "1", "file_names": ["app.py"], "overlays": "dataflowOss", "maxHeapMB": "2048"}

_FLOW = {
    "sink": 'open(os.path.join("/var/files", name))',
    "sinkLine": "6",
    "sinkMethod": "download",
    "sinkFile": "app.py",
    "source": 'request.args.get("name")',
    "sourceKind": "framework",
    "sanitized": False,
    "length": 3,
    "trace": [
        'app.py:download:5 [call] request.args.get("name")',
        "app.py:download:5 [identifier] name",
        'app.py:download:6 [call] open(os.path.join("/var/files", name))',
    ],
}

_SANITIZED_FLOW = {
    **_FLOW,
    "sanitized": True,
    "trace": [
        'app.py:download:5 [call] request.args.get("name")',
        "app.py:download:5 [call] ast.literal_eval(name)",
        'app.py:download:6 [call] open(os.path.join("/var/files", name))',
    ],
}

_DOMINANCE_ROWS = [
    {
        "operation": 'db.execute("SELECT * FROM files WHERE id = " + name)',
        # Inside `download` (lines 4-6 of PY_APP): a row counts only if its own line lies in the asked span.
        "opLine": "6",
        "opMethod": "download",
        "opFile": "app.py",
        "viaCall": "",
        "viaLine": "",
        "viaFile": "",
        "dominatingGuards": ["assert_owner(request.user)"],
    },
    {
        "operation": 'db.execute("SELECT * FROM other")',
        "opLine": "9",
        "opMethod": "sibling",
        "opFile": "app.py",
        "viaCall": "",
        "viaLine": "",
        "viaFile": "",
        "dominatingGuards": [],
    },
]

_INVENTORY = {"kind": "operation_inventory_complete", "operations": 0, "scope": "structural"}


def _method(path, name, start, end, relationship="sibling"):
    """One `context_method` row as `dominance.sc` prints it (`contextRowsFor`, `location`)."""
    return {"kind": "context_method", "path": path, "function": name, "startLine": start, "endLine": end, "relationship": relationship}


def _dominance_context(methods, path="app.py"):
    """The context rows `dominance.sc` appends when asked with `contextEvidence=true`.

    A method is a name or a `(name, start, end)` triple. A bare name gets lines 1 to 99, a span that
    overlaps every function of these small fixtures, so for them the name alone decides resolution;
    the tests about lines give their spans explicitly.
    """
    rows = [{"kind": "context_summary"}]
    for method in methods:
        name, start, end = (method, 1, 99) if isinstance(method, str) else method
        rows.append(_method(path, name, start, end))
    if not methods:
        rows.append({"kind": "context_boundary", "reason": "context_scope_empty:contributor-scan"})
    return rows


class _ScriptedEngine:
    """A scripted engine at the process edge: the real JoernBackend over a fake JVM.

    The producer's instrument sits between the backend and the process boundary, so replacing the
    process call exercises the whole producer -- build, census, queries, causes, records -- with no
    engine installed. The payloads are the shapes the shipped scripts print between their fences:
    the taint flow mode (`trace=true`) always closes its answer with the `operation_inventory_complete`
    marker, and the dominance query, asked with `contextEvidence=true`, appends a `context_summary`
    row and one `context_method` row per method of the asked file (`dominance.sc`, `contextRowsFor`),
    or a `context_scope_empty` boundary when the file holds none.
    """

    def __init__(self, *, census=None, taint=(), dominance=(), exit_code=0, timeout=False, methods=("download", "remove")):
        self.census = _CENSUS if census is None else census
        self.taint = list(taint)
        self.dominance = list(dominance)
        self.methods = tuple(methods)
        self.exit_code = exit_code
        self.timeout = timeout
        self.builds = 0
        self.queries = []

    def _fenced(self, command, payload):
        return subprocess.CompletedProcess(args=command, returncode=0, stdout=f"{BEGIN}\n{json.dumps(payload)}\n{END}\n", stderr="")

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        script = next((part for part in parts if part.endswith(".sc")), "")
        if script:
            name = script.rsplit("/", 1)[-1]
            if name == "census.sc":
                return self._fenced(command, self.census)
            if name == "taint.sc":
                self.queries.append("taint")
                return self._fenced(command, [*self.taint, _INVENTORY])
            if name == "dominance.sc":
                self.queries.append("dominance")
                context = _dominance_context(self.methods) if "contextEvidence=true" in parts else []
                return self._fenced(command, [*self.dominance, *context])
            return self._fenced(command, {})
        self.builds += 1
        if self.timeout:
            raise subprocess.TimeoutExpired(cmd=parts[0], timeout=1)
        if self.exit_code == 0:
            for flag in ("--output", "-o"):
                if flag in parts:
                    built = Path(parts[parts.index(flag) + 1])
                    built.parent.mkdir(parents=True, exist_ok=True)
                    built.write_bytes(b"cpg")
                    break
        return subprocess.CompletedProcess(args=command, returncode=self.exit_code, stdout="", stderr="")


def _joern_row(tmp_path, monkeypatch, engine, text=PY_APP, name="app.py", line=4):
    root, change = repository(tmp_path, text, lines=[[line, line]], name=name)
    monkeypatch.setattr(module, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    return JOERN.compute(root, change, name, line, Context(root, change))


def test_joern_closed_cause_list_matches_the_design():
    # design.md, Amendment 3 (maintainer, 2026-12-05): two statements added to the four of "Producer `joern`".
    assert JOERN_CAUSES == (
        "no source-to-sink path",
        "language not supported",
        "engine did not start",
        "engine timed out",
        "function not found in graph",
        "source could not be read",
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
        # A reason that only resembles one of the new ones keeps the general statement.
        ("dominance_function_unresolved: and more", "engine did not start"),
        ("source_unreadable_elsewhere", "engine did not start"),
    ],
)
def test_failure_reasons_map_to_the_closed_list(reason, statement):
    assert module._cause_statement(reason) == statement
    assert statement in JOERN_CAUSES


def test_a_flow_is_rendered_as_ordered_steps(tmp_path, monkeypatch):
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
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_SANITIZED_FLOW]))
    (flow,) = row["feature.joern.flows"]
    assert "sanitizers ast.literal_eval" in flow.splitlines()
    assert "sanitized yes" in flow.splitlines()


def test_the_dominance_answer_names_operation_guard_and_dominance(tmp_path, monkeypatch):
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    answers = row["feature.joern.dominance"]
    assert len(answers) == 1, "a row of another function is not this location's answer"
    lines = answers[0].splitlines()
    assert 'operation db.execute("SELECT * FROM files WHERE id = " + name) file app.py line 6 method download' in lines
    assert "guard assert_owner(request.user)" in lines
    assert "guard dominates yes" in lines


def test_no_path_is_a_result_of_a_query_that_ran(tmp_path, monkeypatch):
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
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(census=census))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "no_source_bytes"
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["provenance.joern.bytes_read"] == 0


def test_a_graph_that_never_read_the_location_is_a_failure(tmp_path, monkeypatch):
    census = {"files": "1", "methods": "1", "file_names": ["other.py"], "overlays": "dataflowOss", "maxHeapMB": "2048"}
    # The graph read a real file -- nonzero bytes -- just not this one, so the census is the only failure.
    root, change = repository(tmp_path, PY_APP, extra={"other.py": "x = 1\n"}, lines=[[4, 4]], name="app.py")
    monkeypatch.setattr(module, "_engine_call", _ScriptedEngine(census=census, taint=[_FLOW]))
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
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW]))
    assert row["provenance.joern.ok"] is True
    assert row["provenance.joern.reason"] is None
    # Version 2 (task 2.5): the statements of a failure and the subject of a decorator line changed.
    assert row["provenance.joern.version"] == "2"
    assert row["provenance.joern.bytes_read"] == len(PY_APP.encode("utf-8"))
    assert row["provenance.joern.image_digest"] == digest
    assert row["provenance.joern.exit_status"] == 0
    assert row["provenance.joern.startup_seconds"] >= 0
    assert row["provenance.joern.query_seconds"] >= 0
    assert "provenance.joern.joern_version" in row


def test_the_engine_builds_once_per_revision(tmp_path, monkeypatch):
    root, change = repository(tmp_path, TWO_HANDLERS, lines=[[1, 3], [6, 8]], name="app.py")
    # The sink of `download` in TWO_HANDLERS is line 3; `remove` (lines 6-8) holds none of it.
    engine = _ScriptedEngine(taint=[{**_FLOW, "sinkLine": "3"}])
    monkeypatch.setattr(module, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    first = JOERN.compute(root, change, "app.py", 1, ctx)
    second = JOERN.compute(root, change, "app.py", 6, ctx)
    assert engine.builds == 1
    assert engine.queries.count("taint") == 2 and engine.queries.count("dominance") == 2
    assert isinstance(first["feature.joern.flows"], list)
    assert second["feature.joern.flows"] == "no source-to-sink path"
    assert first["provenance.joern.ok"] is True and second["provenance.joern.ok"] is True


# ---- the process edge: a timed-out engine leaves nothing running ----


def _alive(pid):
    """Is `pid` a live process? A zombie has released everything and counts as dead."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


def test_a_timeout_kills_the_engine_process_group(tmp_path):
    # `joern` is a shell script that starts a JVM as a separate process: the stand-in is a shell
    # that starts a long-lived child and waits on it, exactly the shape that leaked JVMs.
    pidfile = tmp_path / "child.pid"
    command = ["sh", "-c", f"sleep 60 >/dev/null 2>&1 & echo $! > {pidfile}; wait"]
    child = None
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            module._engine_call(command, capture_output=True, text=True, timeout=1, check=False)
        child = int(pidfile.read_text().strip())
        deadline = time.monotonic() + 10
        while _alive(child) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not _alive(child), "the engine's own child survived the timeout"
    finally:
        if child is not None and _alive(child):
            os.kill(child, signal.SIGKILL)


def test_a_timeout_kills_a_child_that_ignores_sigterm(tmp_path):
    # The leader dies on SIGTERM at once; its child ignores SIGTERM, as a JVM busy in its shutdown
    # hooks can. A kill that stops once the leader is reaped leaves that child running.
    pidfile = tmp_path / "child.pid"
    # Single quotes, so `$$` is the grandchild's own pid and not the shell's that starts it.
    inner = f'echo $$ > {pidfile}; trap "" TERM; while :; do sleep 1; done'
    command = ["sh", "-c", f"(trap '' TERM; sh -c '{inner}') >/dev/null 2>&1 & wait"]
    child = None
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            module._engine_call(command, capture_output=True, text=True, timeout=1, check=False)
        child = int(pidfile.read_text().strip())
        deadline = time.monotonic() + 5
        while _alive(child) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not _alive(child), "a SIGTERM-ignoring child survived the timeout"
    finally:
        if child is not None and _alive(child):
            os.kill(child, signal.SIGKILL)


def test_a_completed_engine_call_returns_its_exit_and_output(tmp_path):
    done = module._engine_call(["sh", "-c", "echo out; echo err >&2; exit 3"], capture_output=True, text=True, timeout=30, check=False)
    assert done.returncode == 3
    assert done.stdout == "out\n"
    assert done.stderr == "err\n"


class _RecordingEngine(_ScriptedEngine):
    """A scripted engine that keeps the keyword arguments of every invocation."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append(kwargs)
        return super().__call__(command, **kwargs)


def test_every_engine_invocation_carries_the_backend_heap(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENULTRASAST_CPG_HEAP_MB", "1536")
    engine = _RecordingEngine(taint=[_FLOW])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert row["provenance.joern.ok"] is True
    assert engine.calls
    for kwargs in engine.calls:
        env = kwargs.get("env")
        assert env is not None, "an engine invocation ran without the backend's JVM environment"
        assert "-Xmx1536m" in env["JAVA_TOOL_OPTIONS"]


# ---- an unreadable answer is a failure, never a clean "no path" ----


class _SequencedEngine(_ScriptedEngine):
    """A scripted engine whose taint and dominance queries answer from a list, one item per query.

    An item is a payload to print between the fences, an int exit status, or "timeout".
    """

    def __init__(self, *, taint_answers=(), dominance_answers=(), **kwargs):
        super().__init__(**kwargs)
        self.taint_answers = list(taint_answers)
        self.dominance_answers = list(dominance_answers)

    def _answer(self, command, item):
        if item == "timeout":
            raise subprocess.TimeoutExpired(cmd=str(command[0]), timeout=1)
        if isinstance(item, int):
            return subprocess.CompletedProcess(args=command, returncode=item, stdout="", stderr="")
        return self._fenced(command, item)

    def __call__(self, command, **kwargs):
        name = next((str(part) for part in command if str(part).endswith(".sc")), "").rsplit("/", 1)[-1]
        if name == "taint.sc" and self.taint_answers:
            self.queries.append("taint")
            return self._answer(command, self.taint_answers.pop(0))
        if name == "dominance.sc" and self.dominance_answers:
            self.queries.append("dominance")
            return self._answer(command, self.dominance_answers.pop(0))
        return super().__call__(command, **kwargs)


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
    statement = module._cause_statement(reason)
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


# ---- a row counts only if its own file and line lie in the asked span ----
#
# Both scripts answer about a superset of the question: `filename.endsWith(file)` admits a twin file of
# the same tail, a name matches every method of that name, and an empty name asks about the whole file.
# The payloads below are the shapes the real engine printed for these trees on 2026-12-05 (pysrc and
# jssrc, the tree mounted read-only): repo-relative paths, engine end lines that can pass the source's.

TS_CLEAN_MAIN = """export function main(req: any, res: any): void {
  res.send("x");
}
"""

TS_CLEAN_ARROW = """export const main = (req: any, res: any): void => {
  res.send("x");
};
"""

TS_VULN_MAIN = """import * as fs from "fs";

export function main(req: any, res: any): void {
  const name: string = req.query.name;
  res.send(fs.readFileSync("/var/config/" + name, "utf8"));
}
"""

TS_DUP = """import * as fs from "fs";

export class A {
  read(req: any, res: any): void {
    res.send("ok");
  }
}

export class B {
  read(req: any, res: any): void {
    const name: string = req.query.name;
    res.send(fs.readFileSync("/var/config/" + name, "utf8"));
  }
}

export const ping = (req: any, res: any): void => {
  res.send("ok");
};

exports.z = function (req: any, res: any) {
  const name = req.query.name;
  res.send(fs.readFileSync("/var/config/" + name, "utf8"));
};
"""

PY_CLEAN_DOWNLOAD = """def download(request):
    return "hello"
"""

PY_VIEWS = """import os


class A:
    def get(self, request):
        return "ok"


class B:
    def get(self, request):
        name = request.args.get("name")
        return open(os.path.join("/var/files", name)).read()
"""

PY_MODULE = """import os

name = input()
open(name)


def f(request):
    n = request.args.get("x")
    return open(n)
"""


def _flow_at(path, line, method):
    """A flow row whose sink is `path:line`, in the shape `taint.sc` prints with `trace=true`."""
    where = f"{path.rsplit('/', 1)[-1]}:{method}:{line}"
    return {
        **_FLOW,
        "sink": 'fs.readFileSync("/var/config/" + name, "utf8")',
        "sinkFile": path,
        "sinkLine": str(line),
        "sinkMethod": method,
        "inLabeledScope": True,
        "trace": [f"{where} [CALL] req.query.name", f"{where} [IDENTIFIER] name"],
    }


def _taint_answer(*flows):
    """Flow rows, their inventory rows, and the closing marker, as the flow mode prints them."""
    inventory = [
        {"kind": "operation_inventory", "inventoryFile": f["sinkFile"], "inventoryLine": f["sinkLine"], "inventoryMethod": f["sinkMethod"]}
        for f in flows
    ]
    return [*flows, *inventory, {**_INVENTORY, "operations": len(flows)}]


class _Answering(_ScriptedEngine):
    """A scripted engine that answers every taint and dominance question with one fixed payload, verbatim."""

    def __call__(self, command, **kwargs):
        name = next((str(part) for part in command if str(part).endswith(".sc")), "").rsplit("/", 1)[-1]
        if name == "taint.sc":
            self.queries.append("taint")
            return self._fenced(command, self.taint)
        if name == "dominance.sc":
            self.queries.append("dominance")
            return self._fenced(command, self.dominance)
        return super().__call__(command, **kwargs)


def _ask(tmp_path, monkeypatch, files, asks, *, taint, dominance, engine_type=_Answering):
    """The joern producer's rows for each `(path, line)` of `asks`, over one tree and one engine session."""
    (first, text), *rest = files.items()
    (tmp_path / first).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(tmp_path, text, extra=dict(rest), name=first)
    # The TypeScript build goes through the declared frontend, which the backend looks up on PATH; the
    # scripted engine answers every invocation, so the stand-in is never run.
    stubs = tmp_path.parent / f"{tmp_path.name}-bin"
    stubs.mkdir(exist_ok=True)
    for name in ("joern", "joern-parse", "jssrc2cpg", "pysrc2cpg"):
        (stubs / name).write_text("#!/bin/sh\nexit 99\n")
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}")
    change["files"] = [{"path": path, "head_lines": [[1, len(body.splitlines())]]} for path, body in files.items()]
    census = {**_CENSUS, "files": str(len(files)), "file_names": list(files)}
    engine = engine_type(census=census, taint=taint, dominance=dominance)
    monkeypatch.setattr(module, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    return [JOERN.compute(root, change, path, line, ctx) for path, line in asks]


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
    assert module._cause_statement(reason) == "engine did not start"


def test_the_census_names_a_file_only_by_its_own_path(tmp_path):
    assert not module._file_in_graph("app.py", ["webapp.py"], tmp_path)
    assert not module._file_in_graph("src/index.ts", ["packages/x/src/index.ts"], tmp_path)
    assert not module._file_in_graph("packages/x/src/index.ts", ["index.ts"], tmp_path)
    assert not module._file_in_graph("app.py", ["/elsewhere/app.py"], tmp_path)
    assert module._file_in_graph("app.py", ["./app.py"], tmp_path)
    assert module._file_in_graph("src/index.ts", ["packages/x/src/index.ts", "src/index.ts"], tmp_path)
    assert module._file_in_graph("src/index.ts", [str(tmp_path / "src" / "index.ts")], tmp_path)


def test_a_failed_invocation_inside_a_row_fails_it(tmp_path, monkeypatch):
    # Two shards, the first of whose dominance queries exits 1: `query_across` skips it and returns the
    # second shard's answer, so the run hands back rows over a graph it only half asked.
    class _TwoShards(module.JoernBackend):
        def build(self, root, **kwargs):
            result = super().build(root, **kwargs)
            if result is None:
                return None
            whole = result.run
            shards = [result.cpg_path, result.cpg_path]
            return dataclasses.replace(
                result, run=lambda query, params: whole(query, params) if query == "census" else self.query_across(shards, query, params)
            )

    monkeypatch.setattr(module, "JoernBackend", _TwoShards)
    context = _dominance_context(["download"])
    engine = _SequencedEngine(dominance_answers=[1, context], taint_answers=[[_INVENTORY], [_INVENTORY]])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert engine.queries.count("dominance") == 2, engine.queries
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "engine_exit_1"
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


# ---- a changed decorator line belongs to the function it decorates (design.md, Amendment 4) ----
#
# A source span starts at the `def` or at the method's name, never at its decorators: Python's tree puts the
# decorators beside the function in a `decorated_definition`, TypeScript's beside the method in the class body.
# Before task 2.5 a changed decorator line was a module-level location, so a changed auth decorator read "no
# source-to-sink path" and an empty dominance answer while its function held both.

_DECORATOR_LINE = "@login_required\n"

PY_DECORATED = """import os

from flask import Flask, request, send_file

from auth import login_required

app = Flask(__name__)


@app.route("/download")
@login_required
def download():
    name = request.args.get("name")
    return send_file(os.path.join("/var/files", name))
"""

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


def _decorator_change(tmp_path):
    """A change whose only changed line is `@login_required` (line 11): the base holds the function without it."""
    root, base = repository(tmp_path, PY_DECORATED.replace(_DECORATOR_LINE, ""), name="app.py")
    (root / "app.py").write_text(PY_DECORATED)
    _git_in(root, "commit", "-qam", "decorator")
    head = _git_in(root, "rev-parse", "HEAD")
    # The instrument: the change is one added line, the decorator, and nothing else.
    assert _git_in(root, "diff", "--numstat", base["head"], head) == "1\t0\tapp.py"
    assert PY_DECORATED.splitlines()[10] == _DECORATOR_LINE.strip()
    change = {**base, "base": base["head"], "head": head, "files": [{"path": "app.py", "head_lines": [[11, 11]]}]}
    return root, change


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
    asked = module._asked(name, line, ctx)
    assert (asked.name, asked.start, asked.end) == subject[:3]
    # Where the subject's text starts: its first decorator, or its own first line when it has none.
    assert asked.head == subject[3]
    # The decorators are a question's anchor, not rows of the module: the file's spans are unchanged by them.
    assert asked.spans == tuple((span.start, span.end) for span in ctx.ranges(name) if span.kind in ("function", "anonymous"))


def test_a_changed_decorator_line_receives_its_functions_flow_and_dominance_answer(tmp_path, monkeypatch):
    root, change = _decorator_change(tmp_path)
    operation = {**_DOMINANCE_ROWS[0], "operation": 'send_file(os.path.join("/var/files", name))', "opLine": "14", "opMethod": "download"}
    module_call = {**_DOMINANCE_ROWS[1], "operation": "login_required(download)", "opLine": "11", "opMethod": "<module>"}
    context = [{"kind": "context_summary"}, _method("app.py", "<module>", 1, 14), _method("app.py", "download", 12, 14)]
    engine = _CountingAnswers(taint=_taint_answer(_flow_at("app.py", 14, "download")), dominance=[operation, module_call, *context])
    monkeypatch.setattr(module, "_engine_call", engine)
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
    decorator = module._joern_key_parts("app.py", 11, ctx, "cd" * 32, identity)
    body = module._joern_key_parts("app.py", 13, ctx, "cd" * 32, identity)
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
    other_asked = module._asked("app.py", 11, other_ctx)
    assert (other_asked.name, other_asked.start, other_asked.end) == ("download", 12, 14)
    assert module._subject_digest(other_asked, other_ctx.read("app.py")) != decorator["content"]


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
    return [module._asked("files.ts", line, ctx) for line in (5, 10)]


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


# ---- a failed row never carries a result ----


def test_a_failed_row_carries_the_cause_in_both_columns(tmp_path, monkeypatch):
    census = {**_CENSUS, "file_names": ["/elsewhere/app.py"]}
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(census=census, taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "no_source_bytes"
    assert row["provenance.joern.bytes_read"] == 0
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["feature.joern.dominance"] == "engine did not start"


# ---- the reason names the failure that produced this row ----


def test_the_reason_names_this_rows_failure_not_an_earlier_one(tmp_path, monkeypatch):
    root, change = repository(tmp_path, TWO_HANDLERS, lines=[[1, 3], [6, 8]], name="app.py")
    engine = _SequencedEngine(taint_answers=["timeout", 1])
    monkeypatch.setattr(module, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    first = JOERN.compute(root, change, "app.py", 1, ctx)
    second = JOERN.compute(root, change, "app.py", 6, ctx)
    assert first["provenance.joern.reason"] == "engine_timeout"
    assert first["feature.joern.flows"] == "engine timed out"
    assert second["provenance.joern.reason"] == "engine_exit_1"
    assert second["feature.joern.flows"] == "engine did not start"


def test_an_unreadable_source_tree_says_the_source_could_not_be_read(tmp_path, monkeypatch):
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    monkeypatch.setattr(module, "_engine_call", _ScriptedEngine(taint=[_FLOW]))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    if os.geteuid() == 0:
        pytest.skip("root reads a directory whatever its mode, so this cannot make the tree unreadable")
    # A tree git cannot read: the shape a mount the container user cannot open takes.
    (root / ".git").chmod(0)
    try:
        row = JOERN.compute(root, change, "app.py", 4, Context(root, change))
    finally:
        (root / ".git").chmod(0o755)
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

    monkeypatch.setattr(module.tempfile, "mkdtemp", mkdtemp)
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

    class _Refusing(module.JoernBackend):
        def build(self, root, **kwargs):
            self.last_failure = why
            return None

    monkeypatch.setattr(module, "JoernBackend", _Refusing)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW]))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == f"engine_build_refused: {why}"
    assert row["feature.joern.flows"] == "engine did not start"


# ---- the cache through the memory store (task 2.3) ----
#
# A Joern result is stored under a key over everything its answer depends on, a model answer under its request
# digest, sample index and model version, both through the store's blob calls. Every test here uses a FileStore
# under tmp_path: none reads `.env`, none opens the store `OUSAST_MEMORY` names, none touches the network.

_IMAGE_DIGEST = "sha256:" + "cd" * 32
_ORIGIN = "https://example.invalid/fixture/app.git"


def _git_in(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _cached_tree(tmp_path, text=PY_APP, name="app.py", extra=None, origin=_ORIGIN):
    """A fixture repository under tmp_path/repo, with an origin remote unless `origin` is empty."""
    root = tmp_path / "repo"
    root.mkdir()
    root, change = repository(root, text, extra=extra, name=name)
    if origin:
        _git_in(root, "remote", "add", "origin", origin)
    return root, change


def _stub_frontends(tmp_path, monkeypatch):
    """Stand-ins on PATH for the frontends a TypeScript or JavaScript build looks up; the scripted engine answers instead."""
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    for name in ("joern", "joern-parse", "jssrc2cpg", "pysrc2cpg"):
        (stubs / name).write_text("#!/bin/sh\nexit 99\n")
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}")


class _Counting(_ScriptedEngine):
    """A scripted engine that counts every invocation it receives, start-up and query alike, and keeps the commands."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.invocations = 0
        self.commands = []

    def __call__(self, command, **kwargs):
        self.invocations += 1
        self.commands.append([str(part) for part in command])
        return super().__call__(command, **kwargs)


class _CountingAnswers(_Counting, _Answering):
    """A counting engine that answers every taint and dominance question with one fixed payload."""


class _CountingSequenced(_Counting, _SequencedEngine):
    """A counting engine whose taint and dominance questions answer from a list."""


def _run(monkeypatch, store, root, change, asks, engine, probe="on"):
    """One producer run: a fresh Context over the tree, `engine` at the process edge; the rows of `asks`."""
    monkeypatch.setattr(module, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", probe)
    producer = module.joern_producer(store)
    ctx = Context(root, change)
    return [producer.compute(root, change, path, line, ctx) for path, line in asks]


def _features(row):
    """The annotation the driver is handed, as bytes."""
    return json.dumps({key: value for key, value in row.items() if key.startswith("feature.")}, sort_keys=True).encode("utf-8")


def _entry_path(tmp_path, key):
    return tmp_path / "store" / module.JOERN_CACHE_PREFIX / f"{key}.json"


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
        assert module._cause_statement(reason) == expected, reason
    # "source could not be read" is never stored: whether a checkout can be read or written out is the machine's
    # state (permissions, a mount, free space), not the key's (design.md, Amendment 2).
    assert not any(module._cause_statement(reason) == "source could not be read" for reason in module.JOERN_STORED_FAILURES)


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
    monkeypatch.setattr(module, "_engine_call", second_engine)
    monkeypatch.setattr(module, "JoernBackend", _NoBackend)
    ctx = Context(root, change)
    second = module.joern_producer(store).compute(root, change, "app.py", 4, ctx)
    assert second_engine.invocations == 0
    assert module._ENGINE_KEY not in ctx.__dict__, "a cache hit opened an engine session"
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


def test_the_stored_entry_keeps_its_key_and_the_engine_run_that_made_it(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    monkeypatch.delenv(cpg_backend.HEAP_ENV, raising=False)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    entry = json.loads(_entry_path(tmp_path, first["provenance.joern.cache_key"]).read_bytes())
    assert entry["kind"] == "joern_annotation"
    assert entry["outcome"] == "result" and entry["reason"] is None
    assert entry["columns"] == {"flows": first["feature.joern.flows"], "dominance": first["feature.joern.dominance"]}
    for name in ("bytes_read", "image_digest", "joern_version", "exit_status", "startup_seconds", "query_seconds"):
        assert entry["engine"][name] == first[f"provenance.joern.{name}"], name
    key = entry["key"]
    assert key["producer"] == "joern" and key["producer_version"] == module.JOERN_VERSION
    assert key["repository"] == "example.invalid/fixture/app"
    assert key["revision"] == change["head"]
    assert key["path"] == "app.py"
    assert key["subject"] == {"name": "download", "start": 4, "end": 6, "spans": [[4, 6]]}
    assert key["content"] == hashlib.sha256("\n".join(PY_APP.splitlines()[3:6]).encode("utf-8")).hexdigest()
    assert key["language"] == "python"
    queries = Path(cpg_backend.QUERIES_DIR)
    assert [(question["family"], question["query"]) for question in key["questions"]] == [
        ("path", "taint"),
        ("access_control", "dominance"),
    ]
    for question in key["questions"]:
        assert question["query_digest"] == hashlib.sha256((queries / f"{question['query']}.sc").read_bytes()).hexdigest()
        assert len(question["spec_digest"]) == 64
    for name in ("census", "overlay"):
        assert key["startup_scripts"][name] == hashlib.sha256((queries / f"{name}.sc").read_bytes()).hexdigest()
    # The parameters each question is sent, and the code that renders, sends and reads them.
    params = [question["params_digest"] for question in key["questions"]]
    assert all(len(digest) == 64 for digest in params) and params[0] != params[1]
    assert key["code"] == {
        "annotations": hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest(),
        "backend": hashlib.sha256(Path(cpg_backend.__file__).read_bytes()).hexdigest(),
    }
    # What the graph is built from besides the tree: the language handed to the build, the installed engine with
    # the frontend input policy and the operator's JVM options -- every frontend, since a Python build goes
    # through joern-parse, which picks its frontend itself -- and the heap setting.
    assert key["build"] == {
        "language": "python",
        "engine": cpg_backend.engine_runtime_identity(include_tests=True, include_build_configs=True, language=None),
        "heap_mb": "",
    }
    assert key["image_digest"] == "cd" * 32
    assert "joern_version" in key


_TWO_FILE_CENSUS = {**_CENSUS, "files": "2", "file_names": ["app.py", "copy.py"]}
_TWO_FILE_DOMINANCE = [
    *_DOMINANCE_ROWS,
    {"kind": "context_summary"},
    _method("app.py", "download", 4, 6),
    _method("copy.py", "download", 4, 6),
]


def _answers():
    return _CountingAnswers(census=_TWO_FILE_CENSUS, taint=[_FLOW, _INVENTORY], dominance=_TWO_FILE_DOMINANCE)


def _other_repository(tmp_path, monkeypatch, root, change):
    _git_in(root, "remote", "set-url", "origin", "https://example.invalid/fork/app.git")
    return change, "app.py"


def _other_revision(tmp_path, monkeypatch, root, change):
    # A commit that leaves the asked file alone: only the revision differs.
    (root / "NOTES.md").write_text("notes\n")
    _git_in(root, "add", "NOTES.md")
    _git_in(root, "commit", "-qm", "notes")
    return {**change, "head": _git_in(root, "rev-parse", "HEAD")}, "app.py"


def _other_path(tmp_path, monkeypatch, root, change):
    # copy.py holds the very same text in the same revision: only the path differs.
    return change, "copy.py"


def _other_function_content(tmp_path, monkeypatch, root, change):
    # The same lines and spans with another body under the same revision id, in a clean checkout. The edit is
    # committed (a dirty tree turns the cache off), and `git replace` makes the head's id name the edited
    # commit's content: the way a revision id can name other content. A plain commit would change the
    # revision too, and this case could no longer show that the content itself is in the key.
    (root / "app.py").write_text(PY_APP.replace("/var/files", "/srv/files"))
    _git_in(root, "commit", "-qam", "another body")
    _git_in(root, "replace", change["head"], _git_in(root, "rev-parse", "HEAD"))
    _git_in(root, "reset", "-q", "--hard", change["head"])
    assert _git_in(root, "rev-parse", "--verify", "HEAD^{commit}") == change["head"]
    assert "/srv/files" in (root / "app.py").read_text()
    assert _git_in(root, "status", "--porcelain", "--untracked-files=all") == ""
    return change, "app.py"


def _python_specs_whatever_the_language(monkeypatch):
    """Hand every language Python's specs, so a changed language or family changes no spec digest."""
    taint, dominance = module.taint_specs(language="python"), module.dominance_specs(language="python")
    monkeypatch.setattr(module, "taint_specs", lambda **kwargs: {**taint, "injection": taint["path"]})
    monkeypatch.setattr(module, "dominance_specs", lambda **kwargs: dominance)


def _other_language(tmp_path, monkeypatch, root, change):
    _stub_frontends(tmp_path, monkeypatch)
    _python_specs_whatever_the_language(monkeypatch)
    # The graph is built for the language it was built for before, so only the asked file's language differs;
    # the build language has cases of its own.
    monkeypatch.setattr(module, "_dominant_language", lambda ctx: "python")
    monkeypatch.setattr(module, "detect_language", lambda path: "javascript")
    return change, "app.py"


def _other_family(tmp_path, monkeypatch, root, change):
    # The `injection` family is handed the very spec `path` had: only the family's name differs.
    _python_specs_whatever_the_language(monkeypatch)
    monkeypatch.setattr(module, "_TAINT_FAMILY", "injection")
    return change, "app.py"


def _other_spec(tmp_path, monkeypatch, root, change):
    # A spec field the questions are not sent (`model.taint.request_params` leaves `safe_shape_sinks` out):
    # only the spec digest can see it. A field they are sent changes the parameters digest as well.
    real = module.taint_specs

    def widened(**kwargs):
        specs = dict(real(**kwargs))
        specs["path"] = dataclasses.replace(specs["path"], safe_shape_sinks=(*specs["path"].safe_shape_sinks, "os.path.basename"))
        return specs

    monkeypatch.setattr(module, "taint_specs", widened)
    return change, "app.py"


def _other_image(tmp_path, monkeypatch, root, change):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, "sha256:" + "ef" * 32)
    return change, "app.py"


def _other_joern_version(tmp_path, monkeypatch, root, change):
    monkeypatch.setattr(module, "joern_version", lambda: (9, 9, 9))
    return change, "app.py"


def _other_producer_version(tmp_path, monkeypatch, root, change):
    monkeypatch.setattr(module, "JOERN_VERSION", module.JOERN_VERSION + "-next")
    return change, "app.py"


_KEY_PARTS = {
    "repository": _other_repository,
    "revision": _other_revision,
    "path": _other_path,
    "function-content": _other_function_content,
    "language": _other_language,
    "family": _other_family,
    "spec-digest": _other_spec,
    "image-digest": _other_image,
    "joern-version": _other_joern_version,
    "producer-version": _other_producer_version,
}


def _stored_then_hit(tmp_path, monkeypatch, store, root, change):
    """Store the row of app.py:4, then prove this harness hits on unchanged input before anything is changed."""
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _answers())
    assert first["provenance.joern.ok"] is True, first
    assert first["provenance.joern.cache"] == "stored"
    engine = _answers()
    (again,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0 and again["provenance.joern.cache"] == "hit", again
    return first


@pytest.mark.parametrize("part", sorted(_KEY_PARTS))
def test_a_changed_key_part_is_a_miss(tmp_path, monkeypatch, part):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    change, path = _KEY_PARTS[part](tmp_path, monkeypatch, root, change)
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [(path, 4)], engine)
    assert engine.invocations > 0, "a changed key part must start the engine"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]
    assert len(store.blob_names(module.JOERN_CACHE_PREFIX)) == 2


@pytest.mark.parametrize("script", ["taint.sc", "dominance.sc", "census.sc", "overlay.sc"])
def test_a_changed_query_digest_is_a_miss(tmp_path, monkeypatch, script):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    edited = tmp_path / "queries"
    shutil.copytree(cpg_backend.QUERIES_DIR, edited)
    with (edited / script).open("a", encoding="utf-8") as handle:
        handle.write("\n// edited: the same script with one more line\n")
    monkeypatch.setattr(cpg_backend, "QUERIES_DIR", edited)
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed query file must start the engine"
    # The instrument: the engine was handed the edited scripts, not the shipped ones.
    scripts = [part for command in engine.commands for part in command if part.endswith(".sc")]
    assert scripts and all(Path(part).parent == edited for part in scripts), scripts
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


def _taint_sent(name, value):
    """Change one parameter the taint question is sent where the model builds it (`model.taint.request_params`)."""

    def change(real):
        def changed(*args, **kwargs):
            params = real(*args, **kwargs)
            assert params[name] != value, "the change must change the parameter"
            return {**params, name: value}

        return "taint_params", changed

    return change


def _dominance_sent(name, value):
    """Change one parameter the dominance question is sent where the producer adds it (`_requests`)."""

    def change(real):
        def changed(*args, **kwargs):
            requests = real(*args, **kwargs)
            assert requests["dominance"][name] != value, "the change must change the parameter"
            return {**requests, "dominance": {**requests["dominance"], name: value}}

        return "_requests", changed

    return change


_PARAMETER_CHANGES = {
    "callDepth": ("taint", "callDepth", "2", _taint_sent("callDepth", "2")),
    "parameterSources": ("taint", "parameterSources", "true", _taint_sent("parameterSources", "true")),
    "contextEvidence": ("dominance", "contextEvidence", "false", _dominance_sent("contextEvidence", "false")),
}


@pytest.mark.parametrize("parameter", sorted(_PARAMETER_CHANGES))
def test_a_changed_request_parameter_is_a_miss(tmp_path, monkeypatch, parameter):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    query, name, value, edit = _PARAMETER_CHANGES[parameter]
    seam = "taint_params" if query == "taint" else "_requests"
    attribute, changed = edit(getattr(module, seam))
    monkeypatch.setattr(module, attribute, changed)
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed request parameter must start the engine"
    # The instrument: the engine was handed the changed parameter.
    sent = [command for command in engine.commands if any(part.endswith(f"/{query}.sc") for part in command)]
    assert sent and all(f"{name}={value}" in command for command in sent), sent
    assert second["provenance.joern.cache"] == "stored", second
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


def _mixed_history(tmp_path):
    """One head and two changes to it: from `wide` it touches a.ts, b.ts and app.py, from `narrow` only app.py.

    The graph is built for the changed files' dominant language, so `wide` is built as TypeScript (jssrc2cpg)
    and `narrow` as Python (joern-parse), at the same head and over the same tree.
    """
    root = tmp_path / "repo"
    root.mkdir()
    _git_in(root, "init", "-q")
    _git_in(root, "config", "user.name", "Fixture")
    _git_in(root, "config", "user.email", "fixture@example.invalid")
    (root / "app.py").write_text("x = 1\n")
    (root / "a.ts").write_text("// a\n")
    (root / "b.ts").write_text("// b\n")
    _git_in(root, "add", ".")
    _git_in(root, "commit", "-qm", "c0")
    wide_base = _git_in(root, "rev-parse", "HEAD")
    (root / "a.ts").write_text("// a2\nexport function a() { return 1; }\n")
    (root / "b.ts").write_text("// b2\nexport function b() { return 2; }\n")
    _git_in(root, "commit", "-qam", "c1")
    narrow_base = _git_in(root, "rev-parse", "HEAD")
    (root / "app.py").write_text(PY_APP)
    _git_in(root, "commit", "-qam", "head")
    head = _git_in(root, "rev-parse", "HEAD")
    _git_in(root, "remote", "add", "origin", _ORIGIN)

    def change(base):
        files = [{"path": "app.py", "head_lines": [[4, 6]]}]
        return dict(id="fixture", repo="fixture/app", kind="ordinary", base=base, head=head, files=files)

    return root, change(wide_base), change(narrow_base)


class _CensusOfTheFrontend(_Counting):
    """A counting engine whose census lists what the frontend that built the graph reads: jssrc2cpg the
    TypeScript files, joern-parse the Python file. It keeps the name of every build command it ran."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.frontends = []

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if not any(part.endswith(".sc") for part in parts):
            self.frontends.append(parts[0].rsplit("/", 1)[-1])
        if any(part.endswith("/census.sc") for part in parts):
            self.invocations += 1
            self.commands.append(parts)
            files = ["a.ts", "b.ts"] if self.frontends[-1:] == ["jssrc2cpg"] else ["app.py"]
            return self._fenced(command, {**_CENSUS, "files": str(len(files)), "file_names": files})
        return super().__call__(command, **kwargs)


def _recording_build_languages(monkeypatch):
    """Record the language every build is handed, at `JoernBackend.build`."""
    languages = []

    class _Recording(module.JoernBackend):
        def build(self, root, **kwargs):
            languages.append(kwargs.get("language"))
            return super().build(root, **kwargs)

    monkeypatch.setattr(module, "JoernBackend", _Recording)
    return languages


def _language_run(monkeypatch, store, root, change):
    engine = _CensusOfTheFrontend(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    languages = _recording_build_languages(monkeypatch)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    return row, engine, languages


def _key_of(tmp_path, row):
    return json.loads(_entry_path(tmp_path, row["provenance.joern.cache_key"]).read_bytes())["key"]


def test_a_failure_stored_under_one_build_language_is_not_served_under_another(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, wide, narrow = _mixed_history(tmp_path)
    store = FileStore(tmp_path / "store")
    first, engine, languages = _language_run(monkeypatch, store, root, wide)
    # The instrument: two TypeScript files and one Python file changed, so jssrc2cpg built a graph without app.py.
    assert languages == ["typescript"] and engine.frontends == ["jssrc2cpg"]
    assert first["provenance.joern.reason"] == "source_file_absent_from_graph", first
    assert first["provenance.joern.cache"] == "stored"
    second, engine, languages = _language_run(monkeypatch, store, root, narrow)
    assert engine.invocations > 0, "a graph built for another language must start the engine"
    assert languages == ["python"] and engine.frontends == ["joern-parse"]
    assert second["provenance.joern.ok"] is True, second
    assert isinstance(second["feature.joern.flows"], list) and second["feature.joern.flows"]
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]
    # Each key names the very language its build was handed.
    assert _key_of(tmp_path, first)["build"]["language"] == "typescript"
    assert _key_of(tmp_path, second)["build"]["language"] == "python"


def test_a_result_stored_under_one_build_language_is_not_served_under_another(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, wide, narrow = _mixed_history(tmp_path)
    store = FileStore(tmp_path / "store")
    first, engine, languages = _language_run(monkeypatch, store, root, narrow)
    assert languages == ["python"] and engine.frontends == ["joern-parse"]
    assert first["provenance.joern.ok"] is True, first
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"]
    assert first["provenance.joern.cache"] == "stored"
    second, engine, languages = _language_run(monkeypatch, store, root, wide)
    assert engine.invocations > 0, "a graph built for another language must start the engine"
    assert languages == ["typescript"] and engine.frontends == ["jssrc2cpg"]
    assert second["provenance.joern.ok"] is False, second
    assert second["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


class _SeesTheEnvironment(_CountingAnswers):
    """A counting, fixed-answer engine that keeps the JVM options every invocation was started with."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.java_options = []

    def __call__(self, command, **kwargs):
        self.java_options.append((kwargs.get("env") or {}).get("JAVA_TOOL_OPTIONS", ""))
        return super().__call__(command, **kwargs)


_ENGINE_ENVIRONMENT = {
    "java-options": ("JAVA_TOOL_OPTIONS", "-Dfile.encoding=ISO-8859-1"),
    "heap": (cpg_backend.HEAP_ENV, "1536"),
}


@pytest.mark.parametrize("setting", sorted(_ENGINE_ENVIRONMENT))
def test_a_changed_engine_environment_is_a_miss(tmp_path, monkeypatch, setting):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    for variable, _ in _ENGINE_ENVIRONMENT.values():
        monkeypatch.delenv(variable, raising=False)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    variable, value = _ENGINE_ENVIRONMENT[setting]
    monkeypatch.setenv(variable, value)
    engine = _SeesTheEnvironment(census=_TWO_FILE_CENSUS, taint=[_FLOW, _INVENTORY], dominance=_TWO_FILE_DOMINANCE)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed engine setting must start the engine"
    # The instrument: every invocation ran with the changed setting.
    if setting == "heap":
        assert all("-J-Xmx1536m" in command for command in engine.commands), engine.commands
        assert all("-Xmx1536m" in options for options in engine.java_options), engine.java_options
    else:
        assert all(options.startswith(value) for options in engine.java_options), engine.java_options
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


def _joern_installation(tmp_path, monkeypatch):
    """A Joern installation on PATH as `joern_version` and `engine_runtime_identity` read one: the launchers,
    the joern-cli jar that names the version, and the Python frontend's jar. Returns that jar."""
    home = tmp_path / "joern-cli"
    (home / "lib").mkdir(parents=True)
    (home / "lib" / "io.joern.joern-cli-4.0.625.jar").write_bytes(b"joern-cli 4.0.625")
    jar = home / "frontends" / "pysrc2cpg" / "lib" / "io.joern.pysrc2cpg-4.0.625.jar"
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b"pysrc2cpg 4.0.625")
    for name in ("joern", "joern-parse"):
        (home / name).write_text("#!/bin/sh\nexit 99\n")
        (home / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{home}{os.pathsep}{os.environ.get('PATH', '')}")
    return jar


def test_a_changed_engine_installation_is_a_miss(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    jar = _joern_installation(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    # The instrument: the installation the backend finds is this one.
    assert cpg_backend.joern_version() == (4, 0, 625) and first["provenance.joern.joern_version"] == "4.0.625"
    jar.write_bytes(b"pysrc2cpg 4.0.625, rebuilt")
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed frontend must start the engine"
    # The version did not change: only the installed frontend's bytes did.
    assert second["provenance.joern.joern_version"] == "4.0.625"
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


@pytest.mark.parametrize("which", ["annotations", "backend"])
def test_a_changed_producer_or_backend_module_is_a_miss(tmp_path, monkeypatch, which):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    owner = module if which == "annotations" else cpg_backend
    edited = tmp_path / f"{which}.py"
    edited.write_bytes(Path(owner.__file__).read_bytes() + b"\n# edited: the same module with one more line\n")
    monkeypatch.setattr(owner, "__file__", str(edited))
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed module must start the engine"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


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
    statement = module._cause_statement(reason)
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
    monkeypatch.setattr(module, "_engine_call", second_engine)
    monkeypatch.setattr(module, "JoernBackend", _NoBackend)
    ctx = Context(root, change)
    second = module.joern_producer(store).compute(root, change, "app.py", 4, ctx)
    assert second_engine.invocations == 0
    assert module._ENGINE_KEY not in ctx.__dict__, "a cache hit opened an engine session"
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
    real = module._cause_statement
    with monkeypatch.context() as earlier:
        earlier.setattr(module, "JOERN_VERSION", "1")
        earlier.setattr(
            module,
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
        (lambda: _Counting(census={**_CENSUS, "files": "0", "file_names": []}), "no_source_bytes"),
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
        (lambda: module._Absent("engine_timeout"), "engine_timeout"),
        (lambda: module._Absent("engine_exit_137"), "engine_exit_137"),
        (lambda: module._Absent("engine_did_not_start"), "engine_did_not_start"),
        (lambda: module._Absent("engine_failure"), "engine_failure"),
        (lambda: module._Absent("engine_build_refused: the php interpreter cannot read /case/a.php"), None),
        (lambda: OSError("Permission denied"), "source_unreadable: OSError: Permission denied"),
        (lambda: module._Absent("no_source_bytes"), "no_source_bytes"),
        (lambda: module._Absent("language_unsupported"), "language_unsupported"),
        (lambda: ValueError("an unforeseen answer"), "ValueError"),
        (lambda: module._Absent("dominance_function_unresolved: and more"), None),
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
    real = module._joern
    expected = reason or raised().reason

    def failing(*args):
        real(*args)  # the whole engine work of the row, clean: the build, the census and both questions answered
        raise raised()

    monkeypatch.setattr(module, "_joern", failing)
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


@pytest.mark.parametrize("outcome", ["failure", "result"])
@pytest.mark.parametrize("unclean", ["retried-build", "dropped-file"])
def test_a_row_over_engine_work_that_was_not_clean_is_never_stored(tmp_path, monkeypatch, caplog, unclean, outcome):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)  # the frontend a failed joern-parse build is retried with
    root, change = _cached_tree(tmp_path, text=TWO_HANDLERS, extra={"other.py": "x = 1\n"})
    store = FileStore(tmp_path / "store")
    methods = ("other",) if outcome == "failure" else ("download", "remove")
    for _ in range(2):
        engine = {"retried-build": _FirstBuildFails, "dropped-file": _DropsAFile}[unclean](taint=[_FLOW], methods=methods)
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
        for row in rows:
            assert row["provenance.joern.ok"] is (outcome == "result"), row
            if outcome == "failure":
                assert row["provenance.joern.reason"] == "dominance_function_unresolved"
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
    statement = module._cause_statement(reason)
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
    monkeypatch.setattr(module, "_engine_call", _Counting(taint=[_FLOW]))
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


_HELPER = "def helper(name):\n    return name.strip()\n"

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

    monkeypatch.setattr(module.subprocess, "run", run)
    calls = _recording_blob_calls(monkeypatch, store)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert asked, "the producer never asked git whether the checkout is clean"
    assert engine.invocations > 0, "a checkout git cannot vouch for must never be answered from the store"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "off_dirty_tree"
    assert second["provenance.joern.cache_key"] is None
    assert calls == []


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


# ---- the closed input set: a constructed engine environment and an export of the keyed commit ----
#
# Handed the whole process environment and the working tree, the engine reads three open input sets: the
# environment (a locale, the JVM's own option variables, HOME), the working tree (git-ignored files the frontend
# picks its language by), and a process edge whose encodings follow the locale. A key cannot list an open set, so
# the engine is handed a constructed environment and a raw export of the keyed commit, and the key names exactly
# the environment it is handed.

# What reaches no engine. Each changed an answer in the shipped image, or could, while the whole process
# environment was handed on (debugger, 2026-12-05: `LC_ALL=C` turned a found flow into an unresolved function).
_NOISE = {
    "LC_ALL": "C",
    "LC_CTYPE": "C",
    "LANG": "C",
    "_JAVA_OPTIONS": "-Dousast.leak=1",
    "JDK_JAVA_OPTIONS": "-Dousast.leak=2",
    "JAVA_OPTS": "-Dousast.leak=3",
    "NODE_OPTIONS": "--max-old-space-size=64",
    "PHPRC": "/elsewhere/php.ini",
    "TZ": "America/New_York",
    "HOME": "/home/someone-else",
    "OUSAST_X": "1",
}
# What does reach the engine and is keyed: passed on from the backend's JVM environment, or pinned.
_PASSED = {"PATH", "JAVA_HOME", "JAVA_TOOL_OPTIONS", "OUSAST_INCLUDE_TESTS", "OUSAST_INCLUDE_BUILD_CONFIGS"}
_PINNED = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
# What reaches the engine unkeyed: a new empty HOME per session, and the scratch directory.
_UNSTABLE = {"HOME", "TMPDIR"}


def _noisy(monkeypatch):
    for name, value in _NOISE.items():
        monkeypatch.setenv(name, value)


class _SeesEveryEnvironment(_CountingAnswers):
    """A counting, fixed-answer engine that keeps the whole environment of every invocation, and whether that
    invocation's HOME was an empty directory when it started."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.environments = []
        self.homes = []

    def __call__(self, command, **kwargs):
        env = dict(kwargs.get("env") or {})
        self.environments.append(env)
        home = Path(env.get("HOME", "/nonexistent"))
        self.homes.append((str(home), home.is_dir() and not any(home.iterdir())))
        return super().__call__(command, **kwargs)


def test_the_engine_is_handed_exactly_the_keyed_environment_and_the_unstable_pair(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    monkeypatch.setenv("JAVA_HOME", "/opt/fixture-jdk")
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-Dfixture.operator=1")
    monkeypatch.delenv(cpg_backend.HEAP_ENV, raising=False)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    _noisy(monkeypatch)
    store = FileStore(tmp_path / "store")
    engine = _SeesEveryEnvironment(census=_TWO_FILE_CENSUS, taint=[_FLOW, _INVENTORY], dominance=_TWO_FILE_DOMINANCE)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "stored"
    stable = _key_of(tmp_path, row)["engine_environment"]
    # The keyed set: these names and no other, the pinned values, the operator's JVM options first so that ours win.
    assert set(stable) == _PASSED | set(_PINNED), sorted(stable)
    assert {name: stable[name] for name in _PINNED} == _PINNED
    assert stable["PATH"] == os.environ["PATH"] and stable["JAVA_HOME"] == "/opt/fixture-jdk"
    assert stable["OUSAST_INCLUDE_TESTS"] == "1" and stable["OUSAST_INCLUDE_BUILD_CONFIGS"] == "1"
    options = stable["JAVA_TOOL_OPTIONS"].split()
    assert options[0] == "-Dfixture.operator=1" and "-Xmx2048m" in options, options
    assert options[-3:] == ["-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8", "-Dstderr.encoding=UTF-8"], options
    # Every invocation is handed exactly the keyed set and the unstable pair: nothing of the noise passes through.
    assert engine.invocations > 0 and len(engine.environments) == engine.invocations
    homes = set()
    for env in engine.environments:
        unstable = {name: value for name, value in env.items() if name not in stable}
        assert set(unstable) == _UNSTABLE, sorted(unstable)
        assert env == {**stable, **unstable}
        assert unstable["TMPDIR"] == tempfile.gettempdir()
        homes.add(unstable["HOME"])
    # One HOME for the session: a new directory, empty at every invocation, removed when the change is done.
    (home,) = homes
    assert home != _NOISE["HOME"] and all(empty for _, empty in engine.homes), engine.homes
    gc.collect()
    assert not Path(home).exists(), "the session's HOME outlived the change"


def test_a_real_child_of_the_meter_receives_exactly_that_environment(tmp_path, monkeypatch):
    if not Path("/usr/bin/env").is_file():
        pytest.skip("no /usr/bin/env to print a child's environment")
    real_call = module._engine_call
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    _noisy(monkeypatch)
    store = FileStore(tmp_path / "store")
    monkeypatch.setattr(module, "_engine_call", _answers())
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    row = module.joern_producer(store).compute(root, change, "app.py", 4, ctx)
    assert row["provenance.joern.cache"] == "stored", row
    session = ctx.__dict__[module._ENGINE_KEY]
    # The session's own runner, over the real process edge: a child process, not a scripted engine.
    monkeypatch.setattr(module, "_engine_call", real_call)
    done = session.meter.runner(["/usr/bin/env", "-0"], capture_output=True, text=True, timeout=30, check=False)
    assert done.returncode == 0, done.stderr
    child = dict(item.split("=", 1) for item in done.stdout.split("\0") if item)
    stable = _key_of(tmp_path, row)["engine_environment"]
    assert set(child) == set(stable) | _UNSTABLE, sorted(set(child) ^ (set(stable) | _UNSTABLE))
    assert child == {**stable, "HOME": child["HOME"], "TMPDIR": tempfile.gettempdir()}
    assert Path(child["HOME"]).is_dir() and not any(Path(child["HOME"]).iterdir())


def test_the_backend_adds_no_variable_the_engine_environment_would_drop(monkeypatch):
    for name in _PASSED - {"PATH"}:
        monkeypatch.delenv(name, raising=False)
    added = set(cpg_backend.JoernBackend()._jvm_env()) - set(os.environ)
    # The instrument: the backend does add variables of its own here, so the check below is about something.
    assert {"JAVA_TOOL_OPTIONS", "OUSAST_INCLUDE_TESTS", "OUSAST_INCLUDE_BUILD_CONFIGS"} <= added, sorted(added)
    # A variable the backend adds later would be dropped without a word: pass it on and key it, or say why not.
    assert added <= set(module._ENGINE_PASSED), sorted(added - set(module._ENGINE_PASSED))


class _ReadsOneVariable(_Counting):
    """An engine whose answer depends on one variable, as the real JVM's did on the locale: handed the noise value,
    its graph holds no method of the asked file, so the row reads `dominance_function_unresolved`."""

    def __init__(self, variable, noise, **kwargs):
        super().__init__(**kwargs)
        self.variable, self.noise = variable, noise
        self.seen = []

    def __call__(self, command, **kwargs):
        env = kwargs.get("env")
        value = (os.environ if env is None else env).get(self.variable)
        self.seen.append(value)
        self.methods = ("other",) if value == self.noise else ("download", "remove")
        return super().__call__(command, **kwargs)


@pytest.mark.parametrize("variable", sorted(_NOISE))
def test_a_dropped_variable_cannot_change_a_stored_answer(tmp_path, monkeypatch, variable):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    noise = _NOISE[variable]
    # The instrument: this engine does answer otherwise when it is handed the noise.
    probe = _ReadsOneVariable(variable, noise)
    dominance = ["joern", "--script", "dominance.sc", "--param", "contextEvidence=true"]
    assert '"other"' in probe(dominance, env={variable: noise}).stdout
    assert '"other"' not in probe(dominance, env={}).stdout
    default = os.environ.get(variable)
    monkeypatch.setenv(variable, noise)
    first_engine = _ReadsOneVariable(variable, noise, taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], first_engine)
    assert first_engine.invocations > 0
    assert noise not in first_engine.seen, first_engine.seen
    assert first["provenance.joern.ok"] is True, first
    assert first["provenance.joern.cache"] == "stored"
    if default is None:
        monkeypatch.delenv(variable)
    else:
        monkeypatch.setenv(variable, default)
    second_engine = _ReadsOneVariable(variable, noise, taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], second_engine)
    assert second_engine.invocations == 0
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(second) == _features(first)


_KEYED_CHANGES = {
    "PATH": lambda: f"{os.environ['PATH']}{os.pathsep}/opt/fixture-bin",
    "JAVA_HOME": lambda: "/opt/fixture-jdk-2",
    "JAVA_TOOL_OPTIONS": lambda: "-Dfixture.operator=2",
    cpg_backend.HEAP_ENV: lambda: "1536",
}


@pytest.mark.parametrize("variable", sorted(_KEYED_CHANGES))
def test_a_keyed_variable_that_differs_is_another_key(tmp_path, monkeypatch, variable):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    monkeypatch.setenv("JAVA_HOME", "/opt/fixture-jdk")
    monkeypatch.delenv("JAVA_TOOL_OPTIONS", raising=False)
    monkeypatch.delenv(cpg_backend.HEAP_ENV, raising=False)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    value = _KEYED_CHANGES[variable]()
    monkeypatch.setenv(variable, value)
    engine = _SeesEveryEnvironment(census=_TWO_FILE_CENSUS, taint=[_FLOW, _INVENTORY], dominance=_TWO_FILE_DOMINANCE)
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed keyed variable must start the engine"
    # The instrument: every invocation was handed the changed value.
    name, expected = ("JAVA_TOOL_OPTIONS", "-Xmx1536m") if variable == cpg_backend.HEAP_ENV else (variable, value)
    assert all(expected in env.get(name, "") for env in engine.environments), [env.get(name) for env in engine.environments]
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


# A parent Python whose locale is C and whose UTF-8 mode is off: an ASCII file system encoding. The engine is asked
# about functions and paths that carry non-ASCII letters, and prints them back.
_EDGE_HARNESS = r"""
import json
import os
import sys

from openultrasast.hunt import annotations

word = "t\u00e9l\u00e9charger"
os.mkdir(os.path.join(os.fsencode(sys.argv[1]), "dossier-\u00e9".encode("utf-8")))
child = (
    "import os, sys; sys.stdout.buffer.write("
    "os.fsencode(sys.argv[1]) + b'|' + os.fsencode(os.getcwd()) + b'|' + 'r\\u00e9ponse'.encode('utf-8'))"
)
env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}
result = {"filesystem": sys.getfilesystemencoding(), "utf8_mode": sys.flags.utf8_mode}
try:
    done = annotations._engine_call(
        [sys.executable, "-c", child, word], cwd=os.path.join(sys.argv[1], "dossier-\u00e9"), env=env, timeout=60
    )
    result.update(returncode=done.returncode, stdout=done.stdout, stderr=done.stderr)
except Exception as error:
    result["error"] = f"{type(error).__name__}: {error}"
print(json.dumps(result))
"""


def test_the_process_edge_round_trips_non_ascii_under_a_c_locale_parent(tmp_path):
    env = {**os.environ, "LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0"}
    env.pop("PYTHONIOENCODING", None)
    done = subprocess.run([sys.executable, "-c", _EDGE_HARNESS, str(tmp_path)], capture_output=True, env=env, timeout=120, check=False)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[-2000:]
    result = json.loads(done.stdout)
    # The instrument: the parent did run with an ASCII file system encoding and without UTF-8 mode.
    assert result["filesystem"] == "ascii" and result["utf8_mode"] == 0, result
    assert "error" not in result, result
    assert result["returncode"] == 0, result
    assert result["stdout"] == f"t\u00e9l\u00e9charger|{tmp_path}/dossier-\u00e9|r\u00e9ponse"


def test_engine_output_that_is_not_utf8_fails_the_invocation_and_says_so():
    meter = module._EngineMeter()
    with pytest.raises(subprocess.SubprocessError):
        meter.runner(["sh", "-c", "printf 'caf\\351'"], timeout=30)
    assert meter.outcomes == ["undecodable"]
    assert module._failure_reason(meter) == "engine_undecodable"
    assert module._cause_statement("engine_undecodable") == "engine did not start"


def test_git_output_that_is_not_utf8_is_no_answer_and_never_an_exception(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    with (root / ".git" / "config").open("ab") as handle:
        handle.write(b"[ousast]\n\tprobe = caf\xe9\n")
    # The instrument: git does print those bytes.
    printed = subprocess.run(["git", "-C", str(root), "config", "--get", "ousast.probe"], capture_output=True, check=True).stdout
    assert printed == b"caf\xe9\n"
    assert module._git_output(root, "config", "--get", "ousast.probe") is None
    assert module._git_line(root, "config", "--get", "remote.origin.url") == _ORIGIN
    # An origin git prints in bytes that are not UTF-8 names no repository: the cache is off, the row still computed.
    _git_in(root, "config", "--unset", "remote.origin.url")
    with (root / ".git" / "config").open("ab") as handle:
        handle.write(b'[remote "origin"]\n\turl = https://example.invalid/caf\xe9/app.git\n')
    store = FileStore(tmp_path / "store")
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_no_repository"


def test_without_a_utf8_locale_nothing_is_cached(tmp_path, monkeypatch):
    # The instrument: the probe answers in-process, and can say yes and no.
    assert module._locale_available("C.UTF-8") is True
    assert module._locale_available("xx_XX.ousast-absent") is False
    assert module._has_utf8_locale() is True
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    monkeypatch.setattr(module, "_has_utf8_locale", lambda: False)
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


def _snapshot(root):
    """Every regular file under `root` with its bytes and whether it is executable; symbolic links by their target."""
    files, links = {}, {}
    for folder, directories, names in os.walk(root):
        for name in [*directories, *names]:
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                links[relative] = os.readlink(path)
            elif path.is_file():
                files[relative] = (path.read_bytes(), os.access(path, os.X_OK))
    return files, links


def _committed_blobs(root):
    """The regular files of HEAD as git stores them: path to bytes, and whether the mode is 100755."""
    listing = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z", "HEAD"], capture_output=True, check=True).stdout
    blobs = {}
    for entry in filter(None, listing.split(b"\0")):
        meta, path = entry.split(b"\t", 1)
        mode, _, oid = meta.split()
        if mode in (b"100644", b"100755"):
            data = subprocess.run(["git", "-C", str(root), "cat-file", "blob", oid.decode()], capture_output=True, check=True).stdout
            blobs[path.decode()] = (data, mode == b"100755")
    return blobs


class _SnapshotsTheBuild(_Counting):
    """A counting engine that records the tree every build was pointed at, as it stood when the build started."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.build_roots = []
        self.trees = []

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if not any(part.endswith(".sc") for part in parts):
            # `joern-parse <heap> <root> --output <cpg>` and `<frontend> <heap> <root> -o <cpg>` alike.
            self.build_roots.append(Path(parts[2]))
            self.trees.append(_snapshot(Path(parts[2])))
        return super().__call__(command, **kwargs)


def _tricky_checkout(tmp_path):
    """A checkout git calls clean whose working tree is not its commit: an ignored `gen/x.js`, a tracked file
    modified under `--assume-unchanged`, a symbolic link, an executable file and a gitlink with its files."""
    root = tmp_path / "repo"
    root.mkdir()
    _git_in(root, "init", "-q")
    _git_in(root, "config", "user.name", "Fixture")
    _git_in(root, "config", "user.email", "fixture@example.invalid")
    (root / "app.py").write_text("class Plain {}\n")
    _git_in(root, "add", "app.py")
    _git_in(root, "commit", "-qm", "base")
    base = _git_in(root, "rev-parse", "HEAD")
    (root / "app.py").write_text(PY_APP)
    (root / "helper.py").write_text(_HELPER)
    (root / ".gitignore").write_text("gen/\n")
    (root / "run.sh").write_text("#!/bin/sh\necho run\n")
    (root / "run.sh").chmod(0o755)
    os.symlink("app.py", root / "link.py")
    sub = root / "sub"
    sub.mkdir()
    _git_in(sub, "init", "-q")
    _git_in(sub, "config", "user.name", "Fixture")
    _git_in(sub, "config", "user.email", "fixture@example.invalid")
    (sub / "inner.py").write_text("x = 1\n")
    _git_in(sub, "add", "inner.py")
    _git_in(sub, "commit", "-qm", "inner")
    _git_in(root, "add", "app.py", "helper.py", ".gitignore", "run.sh", "link.py", "sub")
    _git_in(root, "commit", "-qm", "head")
    _git_in(root, "remote", "add", "origin", _ORIGIN)
    head = _git_in(root, "rev-parse", "HEAD")
    (root / "gen").mkdir()
    (root / "gen" / "x.js").write_text("export const x = 1;\n")
    _git_in(root, "update-index", "--assume-unchanged", "helper.py")
    (root / "helper.py").write_text("def helper(name):\n    return name\n")
    modes = _git_in(root, "ls-tree", "HEAD")
    assert "120000 blob" in modes and "160000 commit" in modes and "100755 blob" in modes, modes
    assert _git_in(root, "status", "--porcelain", "--untracked-files=all") == ""
    files = [{"path": "app.py", "head_lines": [[4, 6]]}]
    return root, dict(id="fixture", repo="fixture/app", kind="ordinary", base=base, head=head, files=files)


def test_a_clean_checkout_is_built_from_its_commit_not_its_working_tree(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _tricky_checkout(tmp_path)
    # The instrument: the working tree does hold what the build must not see.
    assert (root / "gen" / "x.js").is_file() and (root / "link.py").is_symlink() and (root / "sub" / "inner.py").is_file()
    assert (root / "helper.py").read_text() != _HELPER
    store = FileStore(tmp_path / "store")
    engine = _SnapshotsTheBuild(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "stored"
    (build_root,) = engine.build_roots
    ((files, links),) = engine.trees
    assert build_root.resolve() != root.resolve() and root.resolve() not in build_root.resolve().parents, build_root
    committed = _committed_blobs(root)
    assert files == committed, sorted(set(files) ^ set(committed))
    assert links == {}
    assert files["helper.py"] == (_HELPER.encode("utf-8"), False) and files["run.sh"][1] is True
    assert not any(name.startswith(("gen/", "sub/", ".git/")) or name == "link.py" for name in files), sorted(files)
    # The bytes read are the graph's own files, read back from the export.
    assert row["provenance.joern.bytes_read"] == len(PY_APP.encode("utf-8"))
    gc.collect()
    assert not build_root.exists(), "the export outlived the change"


def test_a_dirty_checkout_is_built_from_its_working_tree_with_the_cache_off(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _tricky_checkout(tmp_path)
    (root / "extra.py").write_text("def sanitize(name):\n    return name\n")
    store = FileStore(tmp_path / "store")
    engine = _SnapshotsTheBuild(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    (build_root,) = engine.build_roots
    assert build_root == root
    ((files, _),) = engine.trees
    assert "extra.py" in files and "gen/x.js" in files
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_dirty_tree"


class _PicksTheMajorityLanguage(_Counting):
    """A counting engine whose graph holds the build tree's majority language, as joern-parse picks its frontend:
    three JavaScript files and one Python file are graphed as JavaScript (debugger, run RY-ignored-js)."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.tree = None

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if not any(part.endswith(".sc") for part in parts):
            self.tree = Path(parts[2])
        if any(part.endswith("/census.sc") for part in parts):
            self.invocations += 1
            self.commands.append(parts)
            names = [path.relative_to(self.tree).as_posix() for path in sorted(self.tree.rglob("*")) if path.is_file()]
            names = [name for name in names if not name.startswith(".git/")]
            python = [name for name in names if name.endswith(".py")]
            javascript = [name for name in names if name.endswith(".js")]
            files = javascript if len(javascript) > len(python) else python
            return self._fenced(command, {**_CENSUS, "files": str(len(files)), "file_names": files})
        return super().__call__(command, **kwargs)


def _ignored_checkout(root, target):
    """Another checkout of the same commit and origin whose working tree holds git-ignored JavaScript files, ignored
    by its own `.git/info/exclude`, so the commit is the same."""
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(root), str(target)], check=True, capture_output=True)
    _git_in(target, "remote", "set-url", "origin", _ORIGIN)
    (target / ".git" / "info").mkdir(exist_ok=True)
    (target / ".git" / "info" / "exclude").write_text("gen/\n")
    (target / "gen").mkdir()
    for name in ("a", "b", "c"):
        (target / "gen" / f"{name}.js").write_text(f"export function {name}(x) {{ return x + 1; }}\n")
    assert _git_in(target, "rev-parse", "HEAD") == _git_in(root, "rev-parse", "HEAD")
    assert _git_in(target, "status", "--porcelain", "--untracked-files=all") == ""
    return target


def test_two_checkouts_of_one_commit_share_one_key_and_one_row(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    clean, change = _cached_tree(tmp_path)
    ignored = _ignored_checkout(clean, tmp_path / "ignored")
    store = FileStore(tmp_path / "store")
    # The checkout with the ignored files first: handed its working tree, this engine graphs JavaScript only.
    first_engine = _PicksTheMajorityLanguage(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (first,) = _run(monkeypatch, store, ignored, change, [("app.py", 4)], first_engine)
    assert first_engine.invocations > 0
    assert first["provenance.joern.ok"] is True, first
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"]
    assert first["provenance.joern.cache"] == "stored"
    second_engine = _PicksTheMajorityLanguage(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (second,) = _run(monkeypatch, store, clean, change, [("app.py", 4)], second_engine)
    assert second_engine.invocations == 0
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(second) == _features(first)
    # And the stored row is the one the clean checkout computes for itself.
    (own,) = _run(monkeypatch, None, clean, change, [("app.py", 4)], _PicksTheMajorityLanguage(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert _features(own) == _features(first)


def test_a_joern_parse_build_keys_every_frontend_it_may_run(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _joern_installation(tmp_path, monkeypatch)
    javascript = tmp_path / "joern-cli" / "frontends" / "jssrc2cpg" / "lib" / "io.joern.jssrc2cpg-4.0.625.jar"
    javascript.parent.mkdir(parents=True)
    javascript.write_bytes(b"jssrc2cpg 4.0.625")
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    build = _key_of(tmp_path, first)["build"]
    assert build["language"] == "python"
    # The instrument: on this installation the declared frontend's identity and every frontend's differ.
    every = cpg_backend.engine_runtime_identity(include_tests=True, include_build_configs=True, language=None)
    assert every != cpg_backend.engine_runtime_identity(include_tests=True, include_build_configs=True, language="python")
    assert build["engine"] == every
    # joern-parse may run jssrc2cpg on a tree whose majority is JavaScript: a rebuilt jssrc2cpg is another key.
    javascript.write_bytes(b"jssrc2cpg 4.0.625, rebuilt")
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed frontend joern-parse may run must start the engine"
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


@pytest.mark.parametrize("path", [b"/etc/passwd", b"..", b"a/../../b.py", b"./a.py", b"a//b.py", b"a/", b".git/config", b"sub/.GIT/x"])
def test_a_path_no_checkout_would_write_refuses_the_export(path):
    with pytest.raises(module._ExportRefused, match="no checkout would write"):
        module._export_path(path)


def test_ordinary_paths_are_written_as_git_stores_them():
    for path in (b"app.py", b"src/.gitignore", b".github/workflows/ci.yml", b"a/b/c.py", b"caf\xc3\xa9.py"):
        assert module._export_path(path) == path


def test_a_listed_path_that_escapes_refuses_the_export_before_anything_is_written(tmp_path, monkeypatch):
    root, _ = _cached_tree(tmp_path)
    revision = _git_in(root, "rev-parse", "HEAD")
    blob = _git_in(root, "rev-parse", "HEAD:app.py").encode("ascii")
    size = _git_in(root, "cat-file", "-s", "HEAD:app.py").encode("ascii")
    real = module._git_bytes

    def listing(where, *args, **kwargs):
        printed = real(where, *args, **kwargs)
        # A crafted tree: the commit's own blob once more, under a name that climbs out of the export.
        return printed + b"100644 blob " + blob + b" " + size + b"\t../escaped.py\0" if "ls-tree" in args else printed

    monkeypatch.setattr(module, "_git_bytes", listing)
    exports = Path(tempfile.gettempdir())
    before = set(exports.glob("ousast-export-*"))
    with pytest.raises(module._ExportRefused, match="no checkout would write"):
        module._export_commit(root, revision)
    assert set(exports.glob("ousast-export-*")) == before
    assert not any(exports.glob("escaped.py")) and not (tmp_path / "escaped.py").exists()


def test_a_listing_that_is_not_one_refuses_the_export_and_raises_nothing_else(tmp_path, monkeypatch):
    root, _ = _cached_tree(tmp_path)
    revision = _git_in(root, "rev-parse", "HEAD")
    blob = _git_in(root, "rev-parse", "HEAD:app.py").encode("ascii")
    real = module._git_bytes

    def listing(where, *args, **kwargs):
        printed = real(where, *args, **kwargs)
        # A blob entry without its size, as `ls-tree` without `-l` or a damaged object store prints it.
        return printed + b"100644 blob " + blob + b" -\tcopy.py\0" if "ls-tree" in args else printed

    monkeypatch.setattr(module, "_git_bytes", listing)
    with pytest.raises(module._ExportRefused, match="no size"):
        module._export_commit(root, revision)


def _no_regular_file(monkeypatch):
    # A commit of symbolic links and gitlinks only.
    monkeypatch.setattr(module, "_export_entries", lambda root, revision: [])


def _stream_stops(monkeypatch):
    # git cat-file ends after the first blob: one file is written, the second never arrives.
    real, written = module._write_blob, []

    def stopping(stream, base, permissions, oid, size, path):
        if written:
            raise module._ExportRefused(f"git cat-file stopped inside blob {oid.decode()}")
        written.append(path)
        real(stream, base, permissions, oid, size, path)

    monkeypatch.setattr(module, "_write_blob", stopping)


def _no_room(monkeypatch):
    # The file system under TMPDIR has no room for the commit's bytes.
    real = shutil.disk_usage
    monkeypatch.setattr(
        module.shutil,
        "disk_usage",
        lambda path: real(path)._replace(free=0) if Path(path).name.startswith("ousast-export-") else real(path),
    )


_EXPORT_FAILURES = {"no-regular-file": _no_regular_file, "stream-stops": _stream_stops, "no-room": _no_room}


@pytest.mark.parametrize("failure", sorted(_EXPORT_FAILURES))
def test_an_export_that_fails_fails_the_row_and_is_never_stored(tmp_path, monkeypatch, failure):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    exports = Path(tempfile.gettempdir())
    before = set(exports.glob("ousast-export-*"))
    _EXPORT_FAILURES[failure](monkeypatch)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0, "no engine is pointed at an export that failed"
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"].startswith("source_unreadable: "), row["provenance.joern.reason"]
    assert row["feature.joern.flows"] == "source could not be read" and row["feature.joern.dominance"] == "source could not be read"
    assert row["provenance.joern.bytes_read"] == 0
    assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []
    assert set(exports.glob("ousast-export-*")) == before, "a failed export left a directory behind"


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


# ---- the engine tests: the shipped image ----

IMAGE = "openultrasast:dev"
_ROW_BEGIN = "---JOERN-ROW-BEGIN---"
_ROW_END = "---JOERN-ROW-END---"

_IMAGE_DRIVER = """import json
import os
import sys
import time
from pathlib import Path

from openultrasast.hunt.annotations import JOERN
from openultrasast.hunt.producers import Context

mode = sys.argv[4]
if mode == "unresolved":
    # Ask the real engine about a function name the graph does not hold.
    # The span stays the real one, so only the name is wrong; it is what both queries are sent.
    import dataclasses

    from openultrasast.hunt import annotations

    real_asked = annotations._asked
    annotations._asked = lambda path, line, ctx: dataclasses.replace(real_asked(path, line, ctx), name="no_such_function")
if mode == "fail":
    shim = Path("/tmp/failing-engine")
    shim.mkdir()
    for name in ("joern", "joern-parse", "pysrc2cpg", "jssrc2cpg"):
        binary = shim / name
        binary.write_text(
            "#!/bin/sh\\n"
            'for argument in "$@"; do\\n'
            '  if [ "$argument" = "--help" ]; then\\n'
            "    exit 0\\n"
            "  fi\\n"
            "done\\n"
            "exit 1\\n"
        )
        binary.chmod(0o755)
    os.environ["PATH"] = str(shim) + ":" + os.environ["PATH"]

change = json.loads(sys.argv[1])
root = Path("/case")
if mode == "rows":
    # Several locations over one graph: one shared Context, so the head revision is built once.
    import hashlib

    from openultrasast.hunt import annotations

    context = Context(root, change)
    row = {
        "rows": [JOERN.compute(root, change, path, int(line), context) for path, line in json.loads(sys.argv[2])],
        # The code that ran: an image built before the edit would answer with the old producer.
        "_module_sha256": hashlib.sha256(Path(annotations.__file__).read_bytes()).hexdigest(),
    }
else:
    row = JOERN.compute(root, change, sys.argv[2], int(sys.argv[3]), Context(root, change))
if mode == "timeout":
    # Every live process whose command line names java, after a grace long enough for a SIGKILL to
    # land and short enough to see a leak: a leaked census JVM measured on 2026-12-05 lived on for
    # about seven seconds after the row, a leaked query JVM for as long as its query runs.
    def javas():
        found = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit() or int(entry.name) == os.getpid():
                continue
            try:
                state = (entry / "stat").read_text().rsplit(")", 1)[1].split()[0]
                argv = (entry / "cmdline").read_bytes().replace(b"\\0", b" ").decode(errors="replace")
            except (OSError, IndexError):
                continue
            if state != "Z" and "java" in argv:
                found.append(entry.name + " " + argv[:200])
        return found
    deadline = time.monotonic() + 2
    while javas() and time.monotonic() < deadline:
        time.sleep(0.5)
    row["_java_processes"] = javas()
print("---JOERN-ROW-BEGIN---")
print(json.dumps(row, sort_keys=True))
print("---JOERN-ROW-END---")
"""


def _shipped_image():
    """The shipped image and its digest, or a skip naming the cause when there is no image to run."""
    try:
        done = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE], capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        pytest.skip(f"no docker daemon to run the shipped image: {error}")
    if done.returncode != 0:
        pytest.skip(f"the {IMAGE} image is absent: {(done.stderr or '').strip()[:160]}")
    return IMAGE, done.stdout.strip()


def _row_from_image(image, digest, root, change, path, line, mode, env=(), options=()):
    """Run the joern producer inside the shipped image against the fixture mounted at /case; return its row.

    `env` items are `NAME=value` set in the container, after the defaults; `options` are more `docker run` options.
    """
    extra = [*options, *(part for item in env for part in ("-e", item))]
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--init",
        "--network",
        "none",
        "--memory",
        "4g",
        "--entrypoint",
        "python",
        "-v",
        f"{root}:/case:ro",
        "-e",
        f"OUSAST_ENGINE_IMAGE_DIGEST={digest}",
        "-e",
        "TMPDIR=/tmp",
        *extra,
        image,
        "-",
        json.dumps(change),
        path,
        str(line),
        mode,
    ]
    done = subprocess.run(command, input=_IMAGE_DRIVER, capture_output=True, text=True, timeout=2400, check=False)
    tail = ((done.stdout or "") + (done.stderr or ""))[-2000:]
    assert done.returncode == 0, f"the in-image producer run exited {done.returncode}:\n{tail}"
    assert _ROW_BEGIN in (done.stdout or "") and _ROW_END in (done.stdout or ""), tail
    payload = done.stdout.split(_ROW_BEGIN, 1)[1].split(_ROW_END, 1)[0].strip()
    return json.loads(payload)


@pytest.mark.docker
@pytest.mark.parametrize(
    ("name", "path", "line", "source_text", "sink_text"),
    [
        ("python", "app.py", 4, "request.args", "open("),
        ("typescript", "handler.ts", 3, "req.query", "readFileSync("),
    ],
)
def test_the_shipped_image_yields_a_nonempty_flow(name, path, line, source_text, sink_text, tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP if name == "python" else TS_APP, lines=[[line, line]], name=path)
    row = _row_from_image(image, digest, root, change, path, line, "run")
    flows = row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, row
    assert source_text in flows[0] and sink_text in flows[0]
    assert "sanitized no" in flows[0]
    assert row["provenance.joern.ok"] is True
    assert row["provenance.joern.image_digest"] == digest
    assert row["provenance.joern.bytes_read"] > 0
    assert row["provenance.joern.exit_status"] == 0
    # A JVM takes seconds to start: a time under one second is a failed launch, not a fast one.
    assert row["provenance.joern.startup_seconds"] > 1.0
    assert row["provenance.joern.query_seconds"] > 1.0
    assert isinstance(row["provenance.joern.joern_version"], str) and row["provenance.joern.joern_version"]
    assert isinstance(row["feature.joern.dominance"], list)


@pytest.mark.docker
def test_an_engine_made_to_exit_nonzero_fails_the_annotation_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "fail")
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_exit_1"
    assert row["provenance.joern.exit_status"] == 1
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["feature.joern.dominance"] == "engine did not start"
    assert row["provenance.joern.image_digest"] == digest


@pytest.mark.docker
def test_a_timed_out_engine_leaves_no_jvm_running_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "timeout", env=("OPENULTRASAST_CPG_QUERY_TIMEOUT=3",))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_timeout"
    assert row["feature.joern.flows"] == "engine timed out"
    assert row["feature.joern.dominance"] == "engine timed out"
    assert row["_java_processes"] == [], "a JVM survived the timeout"


@pytest.mark.docker
def test_the_real_engine_asked_about_an_absent_function_fails_the_annotation(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "unresolved")
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"].endswith("_function_unresolved"), row["provenance.joern.reason"]
    assert row["feature.joern.flows"] == "function not found in graph"
    assert row["feature.joern.dominance"] == "function not found in graph"
    assert row["provenance.joern.bytes_read"] > 0


CLEAN_APP = """def greet(request):
    return "hello"
"""


@pytest.mark.docker
def test_the_real_engine_reads_a_clean_resolved_function_as_no_path(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, CLEAN_APP, lines=[[2, 2]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 2, "run")
    assert row["provenance.joern.ok"] is True, row
    assert row["feature.joern.flows"] == "no source-to-sink path"
    assert row["feature.joern.dominance"] == []
    assert row["provenance.joern.bytes_read"] > 0


def _image_rows(image, digest, root, change, asks, **kwargs):
    """The rows of `asks` from one run of the shipped image, after proving the image holds the producer on disk."""
    answer = _row_from_image(image, digest, root, change, json.dumps(asks), 0, "rows", **kwargs)
    on_disk = hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
    assert answer["_module_sha256"] == on_disk, "the image holds an older producer: rebuild it from HEAD"
    assert len(answer["rows"]) == len(asks)
    return answer["rows"]


@pytest.mark.docker
def test_a_changed_auth_decorator_receives_its_functions_answers_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = _decorator_change(tmp_path)
    assert (root / "app.py").stat().st_size == len(PY_DECORATED.encode("utf-8"))
    decorator, body = _image_rows(image, digest, root, change, [["app.py", 11], ["app.py", 13]])
    # The instrument: the real engine started (a JVM takes seconds), read the tree, and exited 0 for each row.
    for row in (decorator, body):
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
    # The changed `@login_required` line is handed the flow of `download`, its source and its sink at line 14.
    flows = decorator["feature.joern.flows"]
    assert isinstance(flows, list) and flows, decorator
    assert all(" file app.py line 14 method download" in flow for flow in flows), flows
    assert any("request.args" in flow and "send_file(" in flow for flow in flows), flows
    # ... and the dominance answer of `download`: the file operation, its guards, and whether one dominates.
    answers = decorator["feature.joern.dominance"]
    assert isinstance(answers, list) and answers, decorator
    assert any(answer.startswith("operation send_file(") and " file app.py line 14 method download" in answer for answer in answers)
    assert all(answer.splitlines()[-1] in ("guard dominates yes", "guard dominates no") for answer in answers), answers
    # A decorator line and a body line of one function are one subject.
    assert _features(decorator) == _features(body)


TS_NEST = """import * as fs from "fs";

@Controller("files")
export class FilesController {
  @Get(":name")
  @UseGuards(
    AuthGuard,
  )
  read(@Param("name") name: string, @Req() req: any): string {
    return fs.readFileSync("/var/files/" + req.query.name, "utf8");
  }

  @Get("raw")
  @UseGuards(
    (req: any) => fs.readFileSync("/etc/" + req.query.probe, "utf8"),
  )
  raw = (req: any): string => {
    return fs.readFileSync("/var/raw/" + req.query.path, "utf8");
  };
}
"""


@pytest.mark.docker
def test_a_decorated_typescript_method_and_field_receive_their_flows_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, TS_NEST, lines=[[5, 5]], name="files.ts")
    assert (root / "files.ts").stat().st_size == len(TS_NEST.encode("utf-8"))
    # The method `read` (9-11, decorators from line 5) and the field `raw` whose value is an arrow (17-19, decorators
    # from line 13, one of them holding an arrow of its own on line 15): a decorator line and a body line of each.
    asks = [["files.ts", 5], ["files.ts", 10], ["files.ts", 13], ["files.ts", 18]]
    method_decorator, method_body, field_decorator, field_body = rows = _image_rows(image, digest, root, change, asks)
    # The instrument: the real engine started (a JVM takes seconds), read the tree, and exited 0 for each row.
    for row in rows:
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
        assert isinstance(row["feature.joern.dominance"], list), row
    # The changed `@Get` line of the method is handed the method's flow: `req.query.name` into `readFileSync` on line 10.
    flows = method_decorator["feature.joern.flows"]
    assert isinstance(flows, list) and flows, method_decorator
    assert all(" file files.ts line 10 method read" in flow for flow in flows), flows
    assert any("source req.query.name" in flow and "readFileSync(" in flow for flow in flows), flows
    assert _features(method_decorator) == _features(method_body)
    # The field's arrow gets its own flow on line 18, never the flow of the arrow inside its decorator (line 15).
    flows = field_decorator["feature.joern.flows"]
    assert isinstance(flows, list) and flows, field_decorator
    assert all(" file files.ts line 18 " in flow for flow in flows), flows
    assert any("source req.query.path" in flow for flow in flows), flows
    assert not any("req.query.probe" in flow for flow in flows), flows
    assert _features(field_decorator) == _features(field_body)


@pytest.mark.docker
def test_a_commit_that_cannot_be_written_out_says_the_source_could_not_be_read_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, extra={"data/blob.txt": "x" * 200_000}, lines=[[4, 4]], name="app.py")
    # The instrument: the tree is there and readable; what fails is writing the commit out on a TMPDIR of 64 KiB.
    assert (root / "app.py").stat().st_size > 0 and (root / "data" / "blob.txt").stat().st_size == 200_000
    (row,) = _image_rows(
        image, digest, root, change, [["app.py", 4]], env=("TMPDIR=/small",), options=("--tmpfs", "/small:rw,size=64k,mode=1777")
    )
    reason = row["provenance.joern.reason"]
    assert row["provenance.joern.ok"] is False, row
    assert reason.startswith("source_unreadable: the export needs ") and " and /small has " in reason, reason
    assert row["feature.joern.flows"] == "source could not be read"
    assert row["feature.joern.dominance"] == "source could not be read"
    # No engine was pointed at an export that failed, and nothing was read into a graph.
    assert row["provenance.joern.exit_status"] is None and row["provenance.joern.bytes_read"] == 0
    assert row["provenance.joern.image_digest"] == digest


PY_WEBAPP = """import os


def download(request):
    name = request.args.get("name")
    return open(os.path.join("/var/files", name)).read()
"""


def _rows_from_image(tmp_path, files, asks):
    """The joern producer's rows for several locations of one tree, from one run of the shipped image."""
    image, digest = _shipped_image()
    (first, text), *rest = files.items()
    (tmp_path / first).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(tmp_path, text, extra=dict(rest), name=first)
    change["files"] = [{"path": path, "head_lines": [[1, len(body.splitlines())]]} for path, body in files.items()]
    # Prove the instrument reads its input: every asked file is on disk, nonempty, before the image runs.
    for path, _ in asks:
        assert (root / path).stat().st_size > 0, path
    answer = _row_from_image(image, digest, root, change, json.dumps(asks), 0, "rows")
    on_disk = hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
    assert answer["_module_sha256"] == on_disk, "the image holds an older producer: rebuild it from HEAD"
    rows = answer["rows"]
    assert len(rows) == len(asks)
    for row in rows:
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.exit_status"] == 0, row
    return rows


@pytest.mark.docker
def test_the_real_engine_keeps_twin_files_and_anonymous_spans_apart(tmp_path):
    files = {"dup.ts": TS_DUP, "src/index.ts": TS_CLEAN_MAIN, "packages/x/src/index.ts": TS_VULN_MAIN}
    twin, first, vulnerable = _rows_from_image(tmp_path, files, [["src/index.ts", 2], ["dup.ts", 5], ["dup.ts", 11]])
    assert twin["provenance.joern.ok"] is True, twin
    assert twin["feature.joern.flows"] == "no source-to-sink path"
    assert first["provenance.joern.ok"] is True, first
    assert first["feature.joern.flows"] == "no source-to-sink path"
    assert vulnerable["provenance.joern.ok"] is True, vulnerable
    flows = vulnerable["feature.joern.flows"]
    assert isinstance(flows, list) and flows, vulnerable
    assert all(" file dup.ts line 12 " in flow for flow in flows), flows


@pytest.mark.docker
def test_the_real_engine_keeps_same_tail_files_and_same_names_apart(tmp_path):
    files = {"app.py": PY_CLEAN_DOWNLOAD, "webapp.py": PY_WEBAPP, "views.py": PY_VIEWS}
    clean, first, vulnerable = _rows_from_image(tmp_path, files, [["app.py", 2], ["views.py", 6], ["views.py", 11]])
    assert clean["provenance.joern.ok"] is True, clean
    assert clean["feature.joern.flows"] == "no source-to-sink path"
    assert first["provenance.joern.ok"] is True, first
    assert first["feature.joern.flows"] == "no source-to-sink path"
    assert vulnerable["provenance.joern.ok"] is True, vulnerable
    flows = vulnerable["feature.joern.flows"]
    assert isinstance(flows, list) and flows, vulnerable
    assert all(" file views.py line 12 " in flow for flow in flows), flows


# The cached producer in the image, over a store mounted at /store. Every process the producer starts is
# recorded at `subprocess.Popen`, which both the engine's process edge and `subprocess.run` go through: its name,
# and for a process handed an environment of its own, that environment's names and its LC_ALL. The process edge
# hands Popen its arguments and environment as bytes, so both are decoded here before they are named.
_CACHE_DRIVER = """import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

launched = []
environments = []


class _Recording(subprocess.Popen):
    def __init__(self, args, *rest, **kwargs):
        argv = args if isinstance(args, (list, tuple)) else [args]
        launched.append([os.fsdecode(part) if isinstance(part, bytes) else str(part) for part in argv])
        env = kwargs.get("env")
        if env is not None:
            named = {os.fsdecode(name): os.fsdecode(value) for name, value in env.items()}
            environments.append({"name": Path(launched[-1][0]).name, "LC_ALL": named.get("LC_ALL"), "names": sorted(named)})
        super().__init__(args, *rest, **kwargs)


subprocess.Popen = _Recording

from openultrasast.hunt import annotations
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

mode, runs = sys.argv[4], int(sys.argv[5])
if mode == "unresolved":
    # Ask the real engine about a function name the graph does not hold; the span stays the real one.
    import dataclasses

    real_asked = annotations._asked
    annotations._asked = lambda path, line, ctx: dataclasses.replace(real_asked(path, line, ctx), name="no_such_function")

change = json.loads(sys.argv[1])
root = Path("/case")
producer = annotations.joern_producer(FileStore(Path("/store")))
rows = []
for _ in range(runs):
    # One producer run each: a fresh Context, so nothing of the run before is reused but the store.
    launched.clear()
    environments.clear()
    row = producer.compute(root, change, sys.argv[2], int(sys.argv[3]), Context(root, change))
    row["_launched"] = [Path(argv[0]).name for argv in launched]
    row["_engine_environments"] = list(environments)
    row["_outer"] = {name: os.environ.get(name) for name in ("LC_ALL", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS")}
    row["_store_files"] = sorted(str(entry.relative_to("/store")) for entry in Path("/store").rglob("*") if entry.is_file())
    rows.append(row)
payload = {"rows": rows, "_module_sha256": hashlib.sha256(Path(annotations.__file__).read_bytes()).hexdigest()}
print("---JOERN-ROW-BEGIN---")
print(json.dumps(payload, sort_keys=True))
print("---JOERN-ROW-END---")
"""


def _cached_rows_from_image(image, digest, root, store, change, path, line, mode="plain", runs=1, env=()):
    """`runs` runs of the cached joern producer in one container of the shipped image: the fixture at /case, the store at
    /store, and `env` (`NAME=value` items) set in the container."""
    extra = [part for item in env for part in ("-e", item)]
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--init",
        "--network",
        "none",
        "--memory",
        "4g",
        "--entrypoint",
        "python",
        "-v",
        f"{root}:/case:ro",
        "-v",
        f"{store}:/store",
        "-e",
        f"OUSAST_ENGINE_IMAGE_DIGEST={digest}",
        "-e",
        "TMPDIR=/tmp",
        *extra,
        image,
        "-",
        json.dumps(change),
        path,
        str(line),
        mode,
        str(runs),
    ]
    done = subprocess.run(command, input=_CACHE_DRIVER, capture_output=True, text=True, timeout=2400, check=False)
    tail = ((done.stdout or "") + (done.stderr or ""))[-2000:]
    assert done.returncode == 0, f"the in-image producer run exited {done.returncode}:\n{tail}"
    assert _ROW_BEGIN in (done.stdout or "") and _ROW_END in (done.stdout or ""), tail
    payload = json.loads(done.stdout.split(_ROW_BEGIN, 1)[1].split(_ROW_END, 1)[0].strip())
    on_disk = hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
    assert payload["_module_sha256"] == on_disk, "the image holds an older producer: rebuild it from HEAD"
    assert len(payload["rows"]) == runs
    return payload["rows"]


@pytest.mark.docker
def test_a_second_run_in_the_image_starts_no_engine_and_returns_the_same_bytes(tmp_path):
    image, digest = _shipped_image()
    root, change = _cached_tree(tmp_path)
    store = tmp_path / "store"
    store.mkdir()
    assert (root / "app.py").stat().st_size > 0
    (first,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4)
    # The instrument: the first run started the real engine, read the tree and delivered a flow.
    assert "joern" in first["_launched"], first["_launched"]
    assert first["provenance.joern.ok"] is True, first
    assert first["provenance.joern.exit_status"] == 0
    assert first["provenance.joern.bytes_read"] > 0
    assert first["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"], first
    assert first["provenance.joern.cache"] == "stored"
    key = first["provenance.joern.cache_key"]
    assert first["_store_files"] == [f"{module.JOERN_CACHE_PREFIX}/{key}.json"]

    (second,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4)
    assert set(second["_launched"]) <= {"git"}, f"the second run started more than git: {second['_launched']}"
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == key
    assert _features(second) == _features(first)
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0 and second["provenance.joern.query_seconds"] == 0.0
    assert second["provenance.joern.bytes_read"] == (root / "app.py").stat().st_size
    assert second["_store_files"] == first["_store_files"]


@pytest.mark.docker
def test_an_absent_function_asked_twice_in_the_image_is_stored_once_and_starts_no_engine_again(tmp_path):
    # Both producer runs in one container: the second has a fresh Context, so only the store carries over.
    image, digest = _shipped_image()
    root, change = _cached_tree(tmp_path)
    store = tmp_path / "store"
    store.mkdir()
    first, second = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4, mode="unresolved", runs=2)
    # The instrument: the first run started the real engine, read the tree, and the graph lacked the function.
    assert "joern" in first["_launched"], first["_launched"]
    assert first["provenance.joern.ok"] is False, first
    assert first["provenance.joern.reason"] == "dominance_function_unresolved"
    assert first["provenance.joern.exit_status"] == 0
    assert first["provenance.joern.bytes_read"] > 0
    assert first["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
    assert first["provenance.joern.cache"] == "stored"
    key = first["provenance.joern.cache_key"]
    assert first["_store_files"] == [f"{module.JOERN_CACHE_PREFIX}/{key}.json"]

    assert set(second["_launched"]) <= {"git"}, f"the second run started more than git: {second['_launched']}"
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == key
    assert _features(second) == _features(first)
    assert second["provenance.joern.ok"] is False
    assert second["provenance.joern.reason"] == "dominance_function_unresolved"
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0 and second["provenance.joern.query_seconds"] == 0.0
    assert second["_store_files"] == first["_store_files"]


# A function name and a string literal with a non-ASCII letter: under `LC_ALL=C` the JVM read them as ASCII and the
# graph held no `t?l?charger` (debugger, 2026-12-05, run R1: `dominance_function_unresolved`, stored).
PY_ACCENTED = (
    "import os\n\n\n"
    "def t\u00e9l\u00e9charger(request):\n"
    '    name = request.args.get("name")\n'
    '    return open(os.path.join("/var/fichiers-\u00e9", name)).read()\n'
)
_JVM_NOISE = ("_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS")


def _the_engine_ran(row):
    """The run that used the engine: it exited 0, read bytes, and took a JVM's seconds to start."""
    assert "joern" in row["_launched"], row["_launched"]
    assert row["provenance.joern.exit_status"] == 0, row
    assert row["provenance.joern.bytes_read"] > 0, row
    assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"


def _no_engine_ran(row, first):
    """The run that read the store: it started nothing but git and returned the stored row byte for byte."""
    assert set(row["_launched"]) <= {"git"}, f"the second run started more than git: {row['_launched']}"
    assert row["provenance.joern.cache"] == "hit", row
    assert row["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(row) == _features(first)
    assert row["provenance.joern.exit_status"] is None
    assert row["_store_files"] == first["_store_files"]


@pytest.mark.docker
def test_a_foreign_locale_and_jvm_options_cannot_change_a_stored_answer_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = _cached_tree(tmp_path, text=PY_ACCENTED)
    store = tmp_path / "store"
    store.mkdir()
    assert "t\u00e9l\u00e9charger" in (root / "app.py").read_text(encoding="utf-8")
    noise = ("LC_ALL=C", "_JAVA_OPTIONS=-Dousast.leak=1", "JDK_JAVA_OPTIONS=-Dousast.leak=2", "JAVA_OPTS=-Dousast.leak=3")
    (first,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4, env=noise)
    # The instrument: the noise reached the producer's process, and no engine process was handed any of it.
    assert first["_outer"] == {
        "LC_ALL": "C",
        "_JAVA_OPTIONS": "-Dousast.leak=1",
        "JDK_JAVA_OPTIONS": "-Dousast.leak=2",
        "JAVA_OPTS": "-Dousast.leak=3",
    }
    engines = [launch for launch in first["_engine_environments"] if launch["name"] != "git"]
    assert engines, first["_engine_environments"]
    assert all(launch["LC_ALL"] == "C.UTF-8" and not set(_JVM_NOISE) & set(launch["names"]) for launch in engines), engines
    _the_engine_ran(first)
    assert first["provenance.joern.ok"] is True, first
    flows = first["feature.joern.flows"]
    assert isinstance(flows, list) and flows, first
    assert any("t\u00e9l\u00e9charger" in flow for flow in flows) and any("/var/fichiers-\u00e9" in flow for flow in flows), flows
    assert first["provenance.joern.cache"] == "stored"

    (second,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4)
    assert second["_outer"]["LC_ALL"] is None and second["_outer"]["_JAVA_OPTIONS"] is None
    _no_engine_ran(second, first)


@pytest.mark.docker
def test_ignored_files_in_one_checkout_cannot_change_a_stored_answer_in_the_image(tmp_path):
    image, digest = _shipped_image()
    clean, change = _cached_tree(tmp_path)
    ignored = _ignored_checkout(clean, tmp_path / "ignored")
    store = tmp_path / "store"
    store.mkdir()
    # The instrument: the second checkout's working tree is three JavaScript files to one Python file.
    assert len(list((ignored / "gen").glob("*.js"))) == 3 and (ignored / "app.py").stat().st_size > 0
    (first,) = _cached_rows_from_image(image, digest, ignored, store, change, "app.py", 4)
    assert "joern-parse" in first["_launched"], first["_launched"]
    _the_engine_ran(first)
    assert first["provenance.joern.ok"] is True, first
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"], first
    assert first["provenance.joern.cache"] == "stored"

    (second,) = _cached_rows_from_image(image, digest, clean, store, change, "app.py", 4)
    _no_engine_ran(second, first)

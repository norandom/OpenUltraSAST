"""The trace producer and the joern producer: ordered text, or one cause from a closed list."""

import dataclasses
import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from openultrasast.cpg.backend import BEGIN, END
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, JOERN_CAUSES, TRACE, TRACE_CAUSES
from openultrasast.hunt.producers import Context
from openultrasast.hunt.prover import Coverage, ProverResult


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
    assert JOERN_CAUSES == ("no source-to-sink path", "language not supported", "engine did not start", "engine timed out")


@pytest.mark.parametrize(
    ("reason", "statement"),
    [
        ("language_unsupported", "language not supported"),
        ("engine_timeout", "engine timed out"),
        ("engine_did_not_start", "engine did not start"),
        ("engine_exit_1", "engine did not start"),
        ("no_source_bytes", "engine did not start"),
        ("source_file_absent_from_graph", "engine did not start"),
        ("engine_failure", "engine did not start"),
        ("engine_build_refused: the php interpreter cannot read /case/a.php", "engine did not start"),
        ("source_unreadable: git exited 128: fatal: not a git repository", "engine did not start"),
        ("taint_answer_not_a_list", "engine did not start"),
        ("taint_inventory_missing", "engine did not start"),
        ("dominance_answer_not_a_list", "engine did not start"),
        ("dominance_context_missing", "engine did not start"),
        ("dominance_function_unresolved", "engine did not start"),
        ("dominance_scope_empty", "engine did not start"),
    ],
)
def test_failure_reasons_map_to_the_closed_list(reason, statement):
    assert module._cause_statement(reason) == statement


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
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["provenance.joern.bytes_read"] > 0


def test_the_record_holds_the_instrument_fields(tmp_path, monkeypatch):
    digest = "sha256:" + "ab" * 32
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, digest)
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(taint=[_FLOW]))
    assert row["provenance.joern.ok"] is True
    assert row["provenance.joern.reason"] is None
    assert row["provenance.joern.version"] == "1"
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
    assert row["feature.joern.flows"] == "engine did not start"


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
    assert row["feature.joern.flows"] == "engine did not start"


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


def _row_from_image(image, digest, root, change, path, line, mode, env=()):
    """Run the joern producer inside the shipped image against the fixture mounted at /case; return its row."""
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
    assert row["feature.joern.flows"] == "engine did not start"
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

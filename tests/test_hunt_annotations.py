"""The trace producer and the joern producer: ordered text, or one cause from a closed list."""

import json
import subprocess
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
        "opLine": "7",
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


class _ScriptedEngine:
    """A scripted engine at the process edge: the real JoernBackend over a fake JVM.

    The producer's instrument sits between the backend and the process boundary, so replacing the
    process call exercises the whole producer -- build, census, queries, causes, records -- with no
    engine installed. The payloads are the shapes the shipped scripts print between their fences.
    """

    def __init__(self, *, census=None, taint=(), dominance=(), exit_code=0, timeout=False):
        self.census = _CENSUS if census is None else census
        self.taint = list(taint)
        self.dominance = list(dominance)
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
                return self._fenced(command, self.taint)
            if name == "dominance.sc":
                self.queries.append("dominance")
                return self._fenced(command, self.dominance)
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
    assert 'operation db.execute("SELECT * FROM files WHERE id = " + name) file app.py line 7 method download' in lines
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
    row = _joern_row(tmp_path, monkeypatch, _ScriptedEngine(census=census, taint=[_FLOW]))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "source_file_absent_from_graph"
    assert row["feature.joern.flows"] == "engine did not start"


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
    engine = _ScriptedEngine(taint=[_FLOW])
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


# ---- the engine tests: the shipped image ----

IMAGE = "openultrasast:dev"
_ROW_BEGIN = "---JOERN-ROW-BEGIN---"
_ROW_END = "---JOERN-ROW-END---"

_IMAGE_DRIVER = """import json
import os
import sys
from pathlib import Path

from openultrasast.hunt.annotations import JOERN
from openultrasast.hunt.producers import Context

mode = sys.argv[4]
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
row = JOERN.compute(root, change, sys.argv[2], int(sys.argv[3]), Context(root, change))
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


def _row_from_image(image, digest, root, change, path, line, mode):
    """Run the joern producer inside the shipped image against the fixture mounted at /case; return its row."""
    command = [
        "docker", "run", "--rm", "-i", "--init", "--network", "none", "--memory", "4g",
        "--entrypoint", "python",
        "-v", f"{root}:/case:ro",
        "-e", f"OUSAST_ENGINE_IMAGE_DIGEST={digest}",
        "-e", "TMPDIR=/tmp",
        image, "-", json.dumps(change), path, str(line), mode,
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
    assert row["provenance.joern.startup_seconds"] >= 0
    assert row["provenance.joern.query_seconds"] >= 0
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

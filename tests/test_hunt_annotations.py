"""The trace producer: the prover's ordered trace as text, or one cause from the closed list."""

import subprocess

import pytest

from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import TRACE, TRACE_CAUSES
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

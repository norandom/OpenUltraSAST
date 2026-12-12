"""Task 3.3: persisted example pages and one-example reruns (3.5, 3.6; Amendment 24)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tomllib
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

dspy = pytest.importorskip("dspy")
from dspy.clients.cache import Cache  # noqa: E402
from hunt_sampling_fixtures import ScriptedEngine, no_network  # noqa: E402, F401

from openultrasast.hunt import cli, pages, producers, sampling  # noqa: E402
from openultrasast.hunt import program as hp  # noqa: E402

MODEL = "openai/deepseek-flash"
VERSION = "deepseek-flash-2026-12"
Bundle = tuple[Path, str, str]
CHANGE = {
    "id": "change-one",
    "case_id": "case-one",
    "repo": "fixture/repo",
    "base": "0" * 40,
    "head": "",
    "kind": "vulnerability",
    "path": "app.py",
    "function": "second",
    "function_lines": [5, 7],
    "family": "path",
    "files": [{"path": "app.py", "head_lines": [[6, 6]]}],
    "language": "python",
    "label_source": "fixture",
}
ROWS = [
    {
        "change_id": "change-one",
        "path": "app.py",
        "line": 5,
        "feature.diff.hunks": [[5, 6]],
        "feature.source.function": "second",
        "feature.source.span": [5, 7],
        "feature.trace.trace": ["entry: GET /files\n  open(name) at app.py:6, guards required: none"],
        "provenance.trace.ok": True,
        "feature.joern.flows": ["source request.args at app.py:5 -> sink open at app.py:6"],
        "feature.joern.dominance": [],
        "provenance.joern.ok": True,
        "feature.taxonomy.families": [{"id": "path", "definition": "a request names a file the code opens"}],
    }
]
SCRIPTS = [
    '[[ ## findings ## ]]\n[{"path":"app.py","line":6,"family":"path"}]\n\n[[ ## completed ## ]]',
    '[[ ## findings ## ]]\n[{"path":"app.py","line":7,"family":"path"}]\n\n[[ ## completed ## ]]',
    "[[ ## findings ## ]]\n[]\n\n[[ ## completed ## ]]",
]


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.name", "Fixture")
    _git(root, "config", "user.email", "fixture@example.invalid")
    (root / "app.py").write_text("def first():\n    pass\n\n\ndef second(name):\n    return open(name).read()\n")
    _git(root, "add", "app.py")
    _git(root, "commit", "-qm", "fixture")
    return root


def _canonical(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _example_run(change: Mapping[str, Any], arm: str = "A") -> pages.ExampleRun:
    predictions = [
        {"sample": 0, "findings": [{"path": "app.py", "line": 6, "family": "path"}], "failed": False},
        {"sample": 1, "findings": [{"path": "app.py", "line": 7, "family": "path"}], "failed": False},
        {"sample": 2, "findings": [], "failed": False},
    ]
    inputs = hp.render_rows(change, ROWS, {}, mask=())
    filled = pages.page_inputs(predictions)
    record = {"status": "hunt_covered", "mask": [], "inputs_present": sorted(inputs), "usd": 0.0}
    return pages.ExampleRun(arm, "b" * 64, change, ROWS, record, filled.answers, filled.vote, {"trace": "present", "joern": "present"})


def _run_payload(run: pages.ExampleRun) -> dict[str, object]:
    return {
        "arm": run.arm,
        "book_digest": run.book_digest,
        "change": run.change,
        "rows": run.rows,
        "record": run.record,
        "answers": [asdict(answer) for answer in run.answers],
        "vote": [asdict(location) for location in run.vote],
        "annotation": run.annotation,
    }


def _write_entry(directory: Path, run: pages.ExampleRun, checkout: Path) -> tuple[str, str]:
    inputs = hp.render_rows(run.change, run.rows, {}, mask=run.record["mask"])
    payload = {
        "schema_version": 1,
        "example_id": run.change["case_id"],
        "arm": run.arm,
        "run": _run_payload(run),
        "inputs": inputs,
        "source_digests": {"app.py": _digest((checkout / "app.py").read_bytes())},
    }
    body = _canonical(payload)
    content_id = _digest(body)
    page = pages.render_page(run).encode()
    (directory / "examples").mkdir(parents=True, exist_ok=True)
    (directory / "pages").mkdir(exist_ok=True)
    (directory / "examples" / f"{content_id}.json").write_bytes(body)
    (directory / "pages" / f"{content_id}.md").write_bytes(page)
    return content_id, _digest(page)


@pytest.fixture
def bundle(tmp_path: Path, checkout: Path) -> Bundle:
    directory = tmp_path / "run"
    directory.mkdir()
    change = {**CHANGE, "head": _git(checkout, "rev-parse", "HEAD")}
    run = _example_run(change)
    content_id, page_digest = _write_entry(directory, run, checkout)
    program = hp.HuntProgram()
    manifest = {
        "schema_version": 1,
        "book_digest": run.book_digest,
        "model": {
            "name": "deepseek-flash",
            "version": VERSION,
            "temperature": 0.7,
            "max_tokens": 512,
            "adapter": "chat",
        },
        "samples": 3,
        "arms": {
            "A": {
                "mask": [],
                "program": {
                    "kind": "HuntProgram",
                    "tools": False,
                    "max_iters": 8,
                    "state": program.dump_state(),
                    "program_id": hp.program_id(program),
                    "provider_call_ceiling": 3,
                },
            }
        },
        "entries": [{"example_id": "case-one", "arm": "A", "content_id": content_id, "page_digest": page_digest}],
    }
    (directory / "run.json").write_bytes(_canonical(manifest))
    return directory, content_id, pages.render_page(run)


def _lm(engine: ScriptedEngine) -> Any:
    return dspy.LM(MODEL, engine=engine, cache=True, temperature=0.7, max_tokens=512, num_retries=0)


def _patch_lm(monkeypatch: pytest.MonkeyPatch, engine: ScriptedEngine) -> None:
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: _lm(engine))


def _rewrite_example(directory: Path, content_id: str, mutate: Any) -> str:
    old_example = directory / "examples" / f"{content_id}.json"
    payload = json.loads(old_example.read_text())
    mutate(payload)
    body = _canonical(payload)
    replacement = _digest(body)
    (directory / "examples" / f"{replacement}.json").write_bytes(body)
    (directory / "pages" / f"{replacement}.md").write_bytes((directory / "pages" / f"{content_id}.md").read_bytes())
    manifest = json.loads((directory / "run.json").read_text())
    manifest["entries"][0]["content_id"] = replacement
    (directory / "run.json").write_bytes(_canonical(manifest))
    return replacement


def test_project_registers_the_ousast_hunt_entrypoint() -> None:
    project = tomllib.loads(Path("pyproject.toml").read_text())
    assert project["project"]["scripts"]["ousast-hunt"] == "openultrasast.hunt.cli:main"


def test_installed_ousast_hunt_help_has_no_benchmark_import_dependency(tmp_path: Path) -> None:
    distribution, target = tmp_path / "dist", tmp_path / "site"
    subprocess.run(["uv", "build", "--wheel", "--out-dir", str(distribution)], check=True, capture_output=True, text=True)
    wheel = next(distribution.glob("*.whl"))
    subprocess.run(["uv", "pip", "install", "--target", str(target), "--no-deps", str(wheel)], check=True, capture_output=True, text=True)
    (target / "sitecustomize.py").write_text(
        "import sys\nclass Block:\n def find_spec(self, name, *_):\n"
        "  if name == 'benchmarks' or name.startswith('benchmarks.'): raise ModuleNotFoundError(name)\n"
        "sys.meta_path.insert(0, Block())\n"
    )
    environment = {**os.environ, "PYTHONPATH": str(target), "UV_NO_SYNC": "1"}
    result = subprocess.run([str(target / "bin" / "ousast-hunt"), "--help"], cwd=tmp_path, env=environment, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "{run,page,rerun}" in result.stdout


def test_page_prints_the_named_verified_markdown_byte_for_byte(bundle: Bundle, capsys: pytest.CaptureFixture[str]) -> None:
    directory, _content_id, expected = bundle
    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 0
    assert capsys.readouterr().out == expected


def test_page_resolves_only_the_named_index_entry(bundle: Bundle, capsys: pytest.CaptureFixture[str]) -> None:
    directory, _content_id, expected = bundle
    manifest = json.loads((directory / "run.json").read_text())
    manifest["arms"]["B"] = manifest["arms"]["A"]
    manifest["entries"].append({"example_id": "poison", "arm": "B", "content_id": "0" * 64, "page_digest": "0" * 64})
    (directory / "run.json").write_bytes(_canonical(manifest))
    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 0
    assert capsys.readouterr().out == expected


def test_page_refuses_noncanonical_example_bytes_even_when_reindexed(bundle: Bundle, capsys: pytest.CaptureFixture[str]) -> None:
    directory, content_id, _expected = bundle
    path = directory / "examples" / f"{content_id}.json"
    noncanonical = json.dumps(json.loads(path.read_text()), indent=2).encode()
    replacement = _digest(noncanonical)
    path.rename(path.with_name(f"{replacement}.json"))
    path.with_name(f"{replacement}.json").write_bytes(noncanonical)
    manifest = json.loads((directory / "run.json").read_text())
    manifest["entries"][0]["content_id"] = replacement
    (directory / "run.json").write_bytes(_canonical(manifest))
    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 2
    assert "page:" in capsys.readouterr().err


def test_page_and_rerun_bound_an_escaped_lone_surrogate_before_model(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, content_id, _expected = bundle
    old_example = directory / "examples" / f"{content_id}.json"
    payload = json.loads(old_example.read_text())
    payload["inputs"]["diff"] = "\ud800"
    body = (json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode()
    replacement = _digest(body)
    (directory / "examples" / f"{replacement}.json").write_bytes(body)
    manifest = json.loads((directory / "run.json").read_text())
    manifest["entries"][0]["content_id"] = replacement
    (directory / "run.json").write_bytes(_canonical(manifest))
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: pytest.fail("model built"))

    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 2
    page_output = capsys.readouterr()
    assert page_output.out == "" and page_output.err.startswith("page:") and "Traceback" not in page_output.err
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 2
    rerun_output = capsys.readouterr()
    assert rerun_output.out == "" and rerun_output.err.startswith("rerun:") and "Traceback" not in rerun_output.err


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("manifest_schema", True),
        ("manifest_schema", 1.0),
        ("manifest_schema", 2),
        ("samples", 3.0),
        ("samples", 2),
        ("example_schema", True),
        ("example_schema", 1.0),
        ("example_schema", 2),
    ],
)
def test_page_refuses_non_integer_version_and_sample_scalars(
    bundle: Bundle, field: str, bad: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, content_id, _expected = bundle
    if field == "example_schema":
        _rewrite_example(directory, content_id, lambda payload: payload.__setitem__("schema_version", bad))
    else:
        manifest = json.loads((directory / "run.json").read_text())
        manifest["schema_version" if field == "manifest_schema" else "samples"] = bad
        (directory / "run.json").write_bytes(_canonical(manifest))
    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 2
    assert capsys.readouterr().err.startswith("page:")


def test_nul_source_path_is_a_bounded_bundle_refusal_before_model(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, content_id, _expected = bundle

    def damage(payload: dict[str, Any]) -> None:
        digest = payload["source_digests"].pop("app.py")
        payload["source_digests"]["app.py\0escape"] = digest

    _rewrite_example(directory, content_id, damage)
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: pytest.fail("model built"))
    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 2
    page_output = capsys.readouterr()
    assert page_output.out == "" and page_output.err.startswith("page:") and "Traceback" not in page_output.err
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.startswith("rerun:") and "Traceback" not in captured.err


@pytest.mark.parametrize(
    ("field", "bad"),
    [("files", [42]), ("inputs", {"diff": 7}), ("sample", True), ("counts", 1)],
)
def test_page_refuses_canonically_rehashed_malformed_nested_data(
    bundle: Bundle, field: str, bad: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, content_id, _expected = bundle

    def damage(payload: dict[str, Any]) -> None:
        if field == "files":
            payload["run"]["change"]["files"] = bad
        elif field == "inputs":
            payload["inputs"] = bad
        elif field == "sample":
            payload["run"]["answers"][0]["sample"] = bad
        else:
            payload["run"]["vote"][0]["counts"] = bad

    _rewrite_example(directory, content_id, damage)
    assert cli.main(["page", str(directory), "--example", "case-one", "--arm", "A"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.startswith("page:") and "Traceback" not in captured.err


def test_unexpected_runtime_failure_is_bounded_to_type_and_exit_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli.run_bundle, "load", lambda *_args: (_ for _ in ()).throw(RuntimeError("secret detail")))
    assert cli.main(["page", "run", "--example", "case-one", "--arm", "A"]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "page: RuntimeError\n"


@pytest.mark.parametrize("damage", ["schema", "content", "page", "index", "missing"])
def test_page_refuses_mixed_or_edited_bundle_records(bundle: Bundle, damage: str, capsys: pytest.CaptureFixture[str]) -> None:
    directory, content_id, _expected = bundle
    manifest_path = directory / "run.json"
    if damage in {"schema", "index"}:
        manifest = json.loads(manifest_path.read_text())
        manifest["schema_version"] = 2 if damage == "schema" else 1
        if damage == "index":
            manifest["entries"].append(dict(manifest["entries"][0]))
        manifest_path.write_bytes(_canonical(manifest))
    elif damage == "content":
        (directory / "examples" / f"{content_id}.json").write_bytes(b"{}\n")
    elif damage == "page":
        (directory / "pages" / f"{content_id}.md").write_text("edited\n")
    assert cli.main(["page", str(directory), "--example", "absent" if damage == "missing" else "case-one", "--arm", "A"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "page:" in captured.err and "Traceback" not in captured.err


@pytest.mark.parametrize("ceiling", ["nan", "inf", "-0.01"])
def test_rerun_refuses_an_invalid_ceiling_before_building_a_model(
    bundle: Bundle, checkout: Path, ceiling: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, _content_id, _expected = bundle
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: pytest.fail("model built"))
    assert (
        cli.main(["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", ceiling])
        == 2
    )
    assert "rerun:" in capsys.readouterr().err


@pytest.mark.parametrize("damage", ["wrong-head", "tracked", "untracked", "source", "program"])
def test_rerun_refuses_changed_inputs_before_building_a_model(
    bundle: Bundle, checkout: Path, damage: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, content_id, _expected = bundle
    if damage == "wrong-head":
        (checkout / "other.py").write_text("x = 1\n")
        _git(checkout, "add", "other.py")
        _git(checkout, "commit", "-qm", "other")
    elif damage == "tracked":
        (checkout / "app.py").write_text("changed\n")
    elif damage == "untracked":
        (checkout / "extra.py").write_text("untracked\n")
    elif damage == "source":
        _git(checkout, "update-index", "--assume-unchanged", "app.py")
        (checkout / "app.py").write_text("hidden change\n")
    else:
        manifest = json.loads((directory / "run.json").read_text())
        manifest["arms"]["A"]["program"]["program_id"] = "0" * 64
        (directory / "run.json").write_bytes(_canonical(manifest))
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: pytest.fail("model built"))
    result = cli.main(["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"])
    assert result == 2
    assert "rerun:" in capsys.readouterr().err
    assert content_id


def test_rerun_refuses_an_escaping_clean_tracked_symlink_before_reading_its_target(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, _content_id, _expected = bundle
    outside = checkout.parent / "outside.py"
    outside.write_text("outside = True\n")
    (checkout / "app.py").unlink()
    (checkout / "app.py").symlink_to(outside)
    _git(checkout, "add", "app.py")
    _git(checkout, "commit", "-qm", "tracked escaping symlink")
    change = {**CHANGE, "head": _git(checkout, "rev-parse", "HEAD")}
    run = _example_run(change)
    content_id, page_digest = _write_entry(directory, run, checkout)
    manifest = json.loads((directory / "run.json").read_text())
    manifest["book_digest"] = run.book_digest
    manifest["entries"][0] = {
        "example_id": "case-one",
        "arm": "A",
        "content_id": content_id,
        "page_digest": page_digest,
    }
    (directory / "run.json").write_bytes(_canonical(manifest))
    target_was_read = False
    read_bytes = Path.read_bytes

    def observe_read(path: Path) -> bytes:
        nonlocal target_was_read
        if path == outside:
            target_was_read = True
            raise AssertionError("outside target read")
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", observe_read)
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: pytest.fail("model built"))
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 2
    captured = capsys.readouterr()
    assert not target_was_read
    assert captured.out == "" and captured.err.startswith("rerun:") and "Traceback" not in captured.err


def test_rerun_uses_three_fresh_samples_and_publishes_a_separate_attempt(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, content_id, _expected = bundle
    stale = ScriptedEngine(SCRIPTS)
    dspy.cache = Cache(False, True, None)
    program = hp.HuntProgram()
    inputs = hp.render_rows({**CHANGE, "head": _git(checkout, "rev-parse", "HEAD")}, ROWS, {}, mask=())
    with dspy.context(lm=_lm(stale), adapter=dspy.ChatAdapter()):
        sampling.ask(program, inputs, model_version=VERSION)
    engine = ScriptedEngine(SCRIPTS)
    _patch_lm(monkeypatch, engine)
    monkeypatch.setattr(cli.runner, "run", lambda *_args, **_kwargs: pytest.fail("generic runner called"))
    monkeypatch.setattr(producers, "compute_rows", lambda *_args, **_kwargs: pytest.fail("producer called"))
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 0
    output = capsys.readouterr().out
    assert output.startswith("rerun: model=deepseek-flash samples=3 provider_call_ceiling=3 authorization_ceiling_usd=1.0\n")
    assert json.loads(output.splitlines()[-1])["status"] == "complete"
    assert len(engine.requests) == 3 and engine.script == []
    records = list((directory / "reruns" / content_id).glob("*.json"))
    pages_written = list((directory / "reruns" / content_id).glob("*.md"))
    assert len(records) == len(pages_written) == 1
    attempt = json.loads(records[0].read_text())
    assert attempt["status"] == "complete" and attempt["failure"] is None
    assert attempt["original_content_id"] == content_id
    assert [answer["source"] for answer in attempt["answers"]] == ["model"] * 3
    assert [answer["dspy_cache_hits"] for answer in attempt["answers"]] == [0, 0, 0]
    assert [answer["calls"] for answer in attempt["answers"]] == [1, 1, 1]
    assert [answer["stored"] for answer in attempt["answers"]] == [False, False, False]
    assert attempt["measured_usd"] > 0 and attempt["authorization_ceiling_usd"] == 1.0
    assert records[0].read_bytes() == _canonical(attempt)
    assert records[0].stem == _digest(records[0].read_bytes())
    assert pages_written[0].stem == records[0].stem


@pytest.mark.parametrize("failed", [False, True])
def test_fresh_rejects_every_zero_call_sample_including_failed(failed: bool) -> None:
    record = {"source": "model", "dspy_cache_hits": 0, "calls": 0, "failed": failed}
    assert cli.run_bundle._fresh(record) is False


def test_rerun_publishes_provider_exceptions_as_a_failed_non_fresh_attempt(
    bundle: Bundle,
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory, content_id, _expected = bundle
    _patch_lm(monkeypatch, ScriptedEngine([RuntimeError("provider secret")] * 3))
    observed: list[dict[str, Any]] = []
    real_ask = sampling.ask

    def observe(*args: Any, **kwargs: Any) -> Any:
        answers = real_ask(*args, **kwargs)
        observed.extend(cli.run_bundle._answer_record(answer) for answer in answers)
        return answers

    monkeypatch.setattr(cli.run_bundle.sampling, "ask", observe)
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 0
    final = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert final["status"] == "failed"
    path = next((directory / "reruns" / content_id).glob("*.json"))
    record = json.loads(path.read_text())
    assert record["status"] == "failed" and record["failure"] == "non_fresh_samples"
    assert len(record["answers"]) == 3
    assert record["answers"] == observed
    assert [answer["source"] for answer in record["answers"]] == ["model"] * 3
    assert [answer["failed"] for answer in record["answers"]] == [True] * 3
    assert [answer["failure"] for answer in record["answers"]] == ["LMUnexpectedError"] * 3
    assert [answer["calls"] for answer in record["answers"]] == [0] * 3
    assert [answer["dspy_cache_hits"] for answer in record["answers"]] == [0] * 3
    assert path.read_bytes() == _canonical(record)
    assert path.stem == _digest(path.read_bytes()) == final["attempt_id"]
    page = (directory / "reruns" / content_id / f"{path.stem}.md").read_text()
    assert page.count("failed: LMUnexpectedError; the call gave no answer") == 3


def test_rerun_publishes_parse_failures_as_a_failed_non_fresh_attempt(
    bundle: Bundle,
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    directory, content_id, _expected = bundle
    _patch_lm(monkeypatch, ScriptedEngine(["not a structured answer"] * 3))
    observed: list[dict[str, Any]] = []
    real_ask = sampling.ask

    def observe(*args: Any, **kwargs: Any) -> Any:
        answers = real_ask(*args, **kwargs)
        observed.extend(cli.run_bundle._answer_record(answer) for answer in answers)
        return answers

    monkeypatch.setattr(cli.run_bundle.sampling, "ask", observe)
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 0
    final = json.loads(capsys.readouterr().out.splitlines()[-1])
    path = next((directory / "reruns" / content_id).glob("*.json"))
    record = json.loads(path.read_text())
    assert final == {"attempt_id": path.stem, "status": "failed"}
    assert record["status"] == "failed" and record["failure"] == "non_fresh_samples"
    assert record["answers"] == observed
    assert [answer["failed"] for answer in record["answers"]] == [True] * 3
    assert [answer["calls"] for answer in record["answers"]] == [2, 1, 0]
    assert [answer["dspy_cache_hits"] for answer in record["answers"]] == [0, 0, 0]
    assert path.read_bytes() == _canonical(record)
    page = (directory / "reruns" / content_id / f"{path.stem}.md").read_text()
    assert page.count("failed:") == 3


def test_cost_line_is_flushed_before_the_first_scripted_request(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    directory, _content_id, _expected = bundle

    class ObservingEngine(ScriptedEngine):
        def complete(self, request: Any) -> Any:
            if not self.requests:
                assert "samples=3" in capsys.readouterr().out
            return super().complete(request)

    _patch_lm(monkeypatch, ObservingEngine(SCRIPTS))
    assert (
        cli.main(["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]) == 0
    )


def test_a_repeated_identical_attempt_is_create_only_and_idempotent(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, content_id, _expected = bundle
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    assert cli.main(args) == 0
    before = {path.name: path.read_bytes() for path in (directory / "reruns" / content_id).iterdir()}
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    assert cli.main(args) == 0
    assert {path.name: path.read_bytes() for path in (directory / "reruns" / content_id).iterdir()} == before


def test_rerun_restores_the_process_cache_on_success_and_failure(bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory, _content_id, _expected = bundle
    sentinel = Cache(False, True, None)
    dspy.cache = sentinel
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 0 and dspy.cache is sentinel
    monkeypatch.setattr("openultrasast.hunt.run_bundle._build_lm", lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError()))
    assert cli.main(args) == 1 and dspy.cache is sentinel


@pytest.mark.parametrize("conflict", ["page", "json"])
def test_attempt_conflicts_never_publish_a_new_completion_marker(
    bundle: Bundle, checkout: Path, conflict: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, content_id, _expected = bundle
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    assert cli.main(args) == 0
    destination = directory / "reruns" / content_id
    record = next(destination.glob("*.json"))
    page = next(destination.glob("*.md"))
    record.unlink()
    if conflict == "page":
        page.write_text("different page\n")
    else:
        page.unlink()
        record.write_text("different json\n")
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    assert cli.main(args) == 2
    if conflict == "page":
        assert not record.exists()
    else:
        assert not page.exists()


def test_interrupted_attempt_publishes_page_before_json_completion_marker(
    bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, content_id, _expected = bundle
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    real_link = cli.run_bundle.os.link
    calls = 0

    def interrupt(source: Path, destination: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("interrupted")
        real_link(source, destination)

    monkeypatch.setattr(cli.run_bundle.os, "link", interrupt)
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 1
    destination = directory / "reruns" / content_id
    assert list(destination.glob("*.md")) and not list(destination.glob("*.json"))


def test_first_publication_failure_cleans_every_staged_temp(bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory, content_id, _expected = bundle
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    monkeypatch.setattr(cli.run_bundle.os, "link", lambda *_args: (_ for _ in ()).throw(OSError("interrupted")))
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 1
    destination = directory / "reruns" / content_id
    assert not list(destination.glob("*.json")) and not list(destination.glob("*.md"))
    assert not list(destination.glob(".attempt-*"))


def test_second_stage_failure_cleans_the_first_staged_temp(bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory, content_id, _expected = bundle
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    real_stage = cli.run_bundle._Atomic.stage
    calls = 0

    def fail_second(self: Any, directory: Path, destination: Path, body: bytes, staged: dict[Path, Path]) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("second stage interrupted")
        real_stage(self, directory, destination, body, staged)

    monkeypatch.setattr(cli.run_bundle._Atomic, "stage", fail_second)
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 1
    destination = directory / "reruns" / content_id
    assert not list(destination.glob(".attempt-*"))
    assert not list(destination.glob("*.json")) and not list(destination.glob("*.md"))


def test_attempt_fsyncs_directory_after_page_and_before_json(bundle: Bundle, checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory, _content_id, _expected = bundle
    _patch_lm(monkeypatch, ScriptedEngine(SCRIPTS))
    events: list[str] = []
    real_fsync, real_link = cli.run_bundle.os.fsync, cli.run_bundle.os.link

    def observe_fsync(descriptor: int) -> None:
        events.append("dir-fsync" if stat.S_ISDIR(os.fstat(descriptor).st_mode) else "file-fsync")
        real_fsync(descriptor)

    def observe_link(source: Path, destination: Path) -> None:
        events.append(f"link:{destination.suffix}")
        real_link(source, destination)

    monkeypatch.setattr(cli.run_bundle.os, "fsync", observe_fsync)
    monkeypatch.setattr(cli.run_bundle.os, "link", observe_link)
    args = ["rerun", str(directory), "--example", "case-one", "--arm", "A", "--checkout", str(checkout), "--ceiling-usd", "1"]
    assert cli.main(args) == 0
    assert events == ["file-fsync", "file-fsync", "link:.md", "dir-fsync", "link:.json", "dir-fsync"]

"""The cache key: every part of a Joern row's key, and a changed part is a miss."""

import ast
import dataclasses
import hashlib
import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hunt_annotations_fixtures import (
    _CENSUS,
    _DOMINANCE_ROWS,
    _FLOW,
    _IMAGE_DIGEST,
    _INVENTORY,
    _ORIGIN,
    _TWO_FILE_CENSUS,
    _TWO_FILE_DOMINANCE,
    PY_APP,
    _answers,
    _cached_tree,
    _Counting,
    _CountingAnswers,
    _entry_path,
    _features,
    _git_in,
    _joern_installation,
    _key_of,
    _run,
    _stored_then_hit,
    _stub_frontends,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import cache_key, commit_export, engine_session, import_closure, shared
from openultrasast.memory import FileStore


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
    assert key["producer"] == "joern" and key["producer_version"] == shared.JOERN_VERSION
    assert key["census_contract_version"] == CENSUS_CONTRACT_VERSION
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
    # What the graph is built from besides the tree: the language handed to the build, the installed direct
    # frontend with its input policy and the operator's JVM options, and the heap setting.
    assert key["build"] == {
        "language": "python",
        "engine": cpg_backend.engine_runtime_identity(include_tests=True, include_build_configs=True, language="python"),
        "heap_mb": "",
    }
    assert key["image_digest"] == "cd" * 32
    assert "joern_version" in key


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
    taint, dominance = shared.taint_specs(language="python"), shared.dominance_specs(language="python")
    monkeypatch.setattr(shared, "taint_specs", lambda **kwargs: {**taint, "injection": taint["path"]})
    monkeypatch.setattr(shared, "dominance_specs", lambda **kwargs: dominance)


def _other_language(tmp_path, monkeypatch, root, change):
    _stub_frontends(tmp_path, monkeypatch)
    _python_specs_whatever_the_language(monkeypatch)
    # The graph is built for the language it was built for before, so only the asked file's language differs;
    # the build language has cases of its own (`test_hunt_annotations_languages`).
    monkeypatch.setattr(engine_session, "_build_language", lambda language: "python")
    monkeypatch.setattr(shared, "detect_language", lambda path: "javascript")
    return change, "app.py"


def _other_family(tmp_path, monkeypatch, root, change):
    # The `injection` family is handed the very spec `path` had: only the family's name differs.
    _python_specs_whatever_the_language(monkeypatch)
    monkeypatch.setattr(shared, "_TAINT_FAMILY", "injection")
    return change, "app.py"


def _other_spec(tmp_path, monkeypatch, root, change):
    # A spec field the questions are not sent (`model.taint.request_params` leaves `safe_shape_sinks` out):
    # only the spec digest can see it. A field they are sent changes the parameters digest as well.
    real = shared.taint_specs

    def widened(**kwargs):
        specs = dict(real(**kwargs))
        specs["path"] = dataclasses.replace(specs["path"], safe_shape_sinks=(*specs["path"].safe_shape_sinks, "os.path.basename"))
        return specs

    monkeypatch.setattr(shared, "taint_specs", widened)
    return change, "app.py"


def _other_image(tmp_path, monkeypatch, root, change):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, "sha256:" + "ef" * 32)
    return change, "app.py"


def _other_joern_version(tmp_path, monkeypatch, root, change):
    monkeypatch.setattr(shared, "joern_version", lambda: (9, 9, 9))
    return change, "app.py"


def _other_producer_version(tmp_path, monkeypatch, root, change):
    monkeypatch.setattr(shared, "JOERN_VERSION", shared.JOERN_VERSION + "-next")
    return change, "app.py"


def _other_census_contract(tmp_path, monkeypatch, root, change):
    monkeypatch.setattr(cache_key, "CENSUS_CONTRACT_VERSION", CENSUS_CONTRACT_VERSION + "-next")
    return change, "app.py"


_KEY_PARTS = {
    "census-contract-version": _other_census_contract,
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
    attribute, changed = edit(getattr(shared, seam))
    monkeypatch.setattr(shared, attribute, changed)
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

    Before task 2.9 the graph was built for the changed files' dominant language, so `wide` was built as TypeScript
    (jssrc2cpg) and `narrow` as Python (joern-parse), at the same head and over the same tree. Since task 2.9 a row of
    app.py is answered by a Python graph in both.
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

    class _Recording(engine_session.JoernBackend):
        def build(self, root, **kwargs):
            languages.append(kwargs.get("language"))
            return super().build(root, **kwargs)

    monkeypatch.setattr(engine_session, "JoernBackend", _Recording)
    return languages


def _language_run(monkeypatch, store, root, change):
    engine = _CensusOfTheFrontend(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    languages = _recording_build_languages(monkeypatch)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    return row, engine, languages


def test_the_key_of_a_row_does_not_depend_on_the_other_files_of_its_change(tmp_path, monkeypatch):
    # Before task 2.9 `wide` built a TypeScript graph, stored app.py's row as "source_file_absent_from_graph" under the
    # build language "typescript", and `narrow` was another key. Since task 2.9 the row's own file names its build.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, wide, narrow = _mixed_history(tmp_path)
    # The instrument: the wide change does touch two TypeScript files beside app.py, the narrow one app.py alone.
    assert _git_in(root, "diff", "--name-only", wide["base"], wide["head"]).split() == ["a.ts", "app.py", "b.ts"]
    assert _git_in(root, "diff", "--name-only", narrow["base"], narrow["head"]).split() == ["app.py"]
    store = FileStore(tmp_path / "store")
    first, engine, languages = _language_run(monkeypatch, store, root, wide)
    assert languages == ["python"] and engine.frontends == ["pysrc2cpg"]
    assert first["provenance.joern.ok"] is True, first
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"]
    assert first["provenance.joern.cache"] == "stored"
    assert _key_of(tmp_path, first)["build"]["language"] == "python"
    second, engine, languages = _language_run(monkeypatch, store, root, narrow)
    assert engine.invocations == 0 and languages == [], "the same row of the same head must start no engine"
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(second) == _features(first)


def _python_frontend_commands(engine):
    return [command for command in engine.commands if command[0].rsplit("/", 1)[-1] == "pysrc2cpg"]


def test_a_python_change_in_a_typescript_majority_tree_uses_the_python_frontend(tmp_path, monkeypatch):
    # Two TypeScript files to one Python file, and a change to app.py alone. The declared row language must choose
    # pysrc2cpg directly, so repository majority can never route the asked Python file through jssrc2cpg.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, _, narrow = _mixed_history(tmp_path)
    store = FileStore(tmp_path / "store")
    _, engine, languages = _language_run(monkeypatch, store, root, narrow)
    assert languages == ["python"]
    (direct,) = _python_frontend_commands(engine)
    assert Path(direct[2]).name.startswith("ousast-export-"), direct
    assert not any(command[0].rsplit("/", 1)[-1] == "joern-parse" for command in engine.commands)


def test_a_change_of_no_known_language_still_builds_and_keys_the_asked_files_language(tmp_path, monkeypatch):
    # Before task 2.9 a change whose diff held no file of a known language handed the build no language and the tree's
    # majority chose the frontend. The asked file now names Python and therefore its direct frontend and cache identity.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _joern_installation(tmp_path, monkeypatch)
    other = tmp_path / "joern-cli" / "frontends" / "jssrc2cpg" / "lib" / "io.joern.jssrc2cpg-4.0.625.jar"
    other.parent.mkdir(parents=True)
    other.write_bytes(b"jssrc2cpg 4.0.625")
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    (root / "NOTES.md").write_text("notes\n")
    _git_in(root, "add", "NOTES.md")
    _git_in(root, "commit", "-qm", "notes")
    change = {**change, "base": change["head"], "head": _git_in(root, "rev-parse", "HEAD")}
    # The instrument: the change touches no file of a known language.
    assert _git_in(root, "diff", "--name-only", change["base"], change["head"]) == "NOTES.md"
    store = FileStore(tmp_path / "store")
    engine = _answers()
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert first["provenance.joern.ok"] is True and first["provenance.joern.cache"] == "stored", first
    assert len(_python_frontend_commands(engine)) == 1
    assert not any(command[0].rsplit("/", 1)[-1] == "joern-parse" for command in engine.commands)
    assert _key_of(tmp_path, first)["build"]["language"] == "python"
    # A rebuilt jssrc2cpg answers no Python row: the stored entry is read back and nothing starts.
    other.write_bytes(b"jssrc2cpg 4.0.625, rebuilt")
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0 and second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]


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


# Every module of the producer's package is in the key (task 2.6). The key lists the package where the interpreter
# loaded it, so a module added to the producer voids the stored entries without anyone adding it to a list; these
# cases list the package on disk on their own, and fail when the key leaves a module out.
_PACKAGE_MODULES = sorted(path.stem for path in Path(module.__file__).parent.glob("*.py") if path.stem != "__init__")


def _imported_by(name):
    """The modules of the package that `name` imports, read from its source (`from . import x`, `from .x import y`)."""
    tree = ast.parse((Path(module.__file__).parent / f"{name}.py").read_text())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            found.update([node.module] if node.module else [alias.name for alias in node.names])
    return found


def test_the_key_holds_every_module_of_the_package_and_every_module_the_joern_path_imports(tmp_path, monkeypatch):
    # The instrument: the package is split, and the joern producer lives in it.
    assert len(_PACKAGE_MODULES) > 1 and module.joern_producer.__module__ == f"{module.__name__}.cache"
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    store = FileStore(tmp_path / "store")
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert first["provenance.joern.cache"] == "stored", first
    key = json.loads(_entry_path(tmp_path, first["provenance.joern.cache_key"]).read_bytes())["key"]
    package = Path(module.__file__).parent
    assert key["modules"] == {name: hashlib.sha256((package / f"{name}.py").read_bytes()).hexdigest() for name in _PACKAGE_MODULES}
    # The Joern path, followed through the relative imports from the module that holds the producer.
    reached, todo = set(), ["cache"]
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            todo.extend(_imported_by(name))
    assert len(reached) > 1 and reached <= set(key["modules"]), sorted(reached - set(key["modules"]))


@pytest.mark.parametrize("name", _PACKAGE_MODULES)
def test_a_changed_module_of_the_producer_is_a_miss(tmp_path, monkeypatch, name):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    owner = importlib.import_module(f"{module.__name__}.{name}")
    edited = tmp_path / f"{name}.py"
    edited.write_bytes(Path(owner.__file__).read_bytes() + b"\n# edited: the same module with one more line\n")
    monkeypatch.setattr(owner, "__file__", str(edited))
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, f"a changed {name}.py must start the engine"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    assert second["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


def test_git_output_that_is_not_utf8_is_no_answer_and_never_an_exception(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    with (root / ".git" / "config").open("ab") as handle:
        handle.write(b"[ousast]\n\tprobe = caf\xe9\n")
    # The instrument: git does print those bytes.
    printed = subprocess.run(["git", "-C", str(root), "config", "--get", "ousast.probe"], capture_output=True, check=True).stdout
    assert printed == b"caf\xe9\n"
    assert commit_export._git_output(root, "config", "--get", "ousast.probe") is None
    assert commit_export._git_line(root, "config", "--get", "remote.origin.url") == _ORIGIN
    # An origin git prints in bytes that are not UTF-8 names no repository: the cache is off, the row still computed.
    _git_in(root, "config", "--unset", "remote.origin.url")
    with (root / ".git" / "config").open("ab") as handle:
        handle.write(b'[remote "origin"]\n\turl = https://example.invalid/caf\xe9/app.git\n')
    store = FileStore(tmp_path / "store")
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_no_repository"


# Task 4.4 (design.md Amendment 17): the image digest no longer covers this project's own package, so every module of
# `openultrasast` the Joern path can import is in the key by its bytes ("closure"). The set is the static import
# closure of the producer's package; these cases check it against modules a survey found on the path, and against one
# that is clearly not (the MCP server).
_SURVEYED = (
    "openultrasast.cpg.artifact",
    "openultrasast.cpg.capability",
    "openultrasast.cpg.session",
    "openultrasast.hunt.producers",
    "openultrasast.hunt.table",
    "openultrasast.memory",
    "openultrasast.model.contracts",
    "openultrasast.model.dominance",
    "openultrasast.model.specs",
    "openultrasast.model.taint",
    "openultrasast.preprocess",
    "openultrasast.semantic.cst",
    "openultrasast.source",
)
_UNRELATED = "openultrasast.mcp"


@pytest.fixture
def fresh_closure():
    """The closure's digests are read once per process: start and end each case with none read."""
    import_closure.closure_digests.cache_clear()
    yield
    import_closure.closure_digests.cache_clear()


def _edit_module(tmp_path, monkeypatch, name):
    """Point the loaded module at a copy with one more line, where the key's module-bytes reader reads it."""
    owner = importlib.import_module(name)
    edited = tmp_path / f"{name}.py"
    edited.write_bytes(Path(owner.__file__).read_bytes() + b"\n# edited: the same module with one more line\n")
    monkeypatch.setattr(owner, "__file__", str(edited))
    import_closure.closure_digests.cache_clear()


def test_the_closure_holds_the_surveyed_modules_and_not_the_mcp_server():
    names = import_closure.closure_names()
    assert names == tuple(sorted(set(names)))
    assert set(_SURVEYED) <= set(names), sorted(set(_SURVEYED) - set(names))
    producer = {module.__name__, cpg_backend.__name__, *(f"{module.__name__}.{name}" for name in _PACKAGE_MODULES)}
    assert producer <= set(names), sorted(producer - set(names))
    assert _UNRELATED not in names
    # The instrument: the unrelated module exists and resolves to a file of the package.
    assert import_closure._module_path(_UNRELATED) == Path(importlib.import_module(_UNRELATED).__file__)


@pytest.mark.parametrize("name", _SURVEYED)
def test_a_changed_module_the_joern_path_imports_is_a_miss(tmp_path, monkeypatch, fresh_closure, name):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    _edit_module(tmp_path, monkeypatch, name)
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, f"a changed {name} must start the engine"
    assert second["provenance.joern.ok"] is True, second
    assert second["provenance.joern.cache"] == "stored"
    before, after = _key_of(tmp_path, first), _key_of(tmp_path, second)
    assert [part for part in before if before[part] != after[part]] == ["closure"]
    assert [each for each in before["closure"] if before["closure"][each] != after["closure"][each]] == [name]


def test_a_changed_module_outside_the_closure_is_a_hit(tmp_path, monkeypatch, fresh_closure):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    shipped = import_closure._module_bytes(_UNRELATED)
    _edit_module(tmp_path, monkeypatch, _UNRELATED)
    # The instrument: the reader the key uses sees the edit.
    assert import_closure._module_bytes(_UNRELATED) != shipped
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0 and second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]


def test_the_closure_is_read_once_per_process(monkeypatch, fresh_closure):
    read = []
    real = import_closure._module_bytes
    monkeypatch.setattr(import_closure, "_module_bytes", lambda name: read.append(name) or real(name))
    first = dict(import_closure.closure_digests())
    assert sorted(read) == list(import_closure.closure_names())
    assert dict(import_closure.closure_digests()) == first and len(read) == len(first)


_PROBE = """
import json, sys
{imports}
before = sorted(name for name in sys.modules if name.split(".")[0] == "openultrasast")
from openultrasast.hunt.annotations import import_closure
print(json.dumps({{"before": before, "closure": dict(import_closure.closure_digests())}}))
"""


def _closure_in_a_fresh_process(seed, first):
    code = _PROBE.format(imports="\n".join(f"import {name}" for name in first))
    env = {**os.environ, "PYTHONHASHSEED": seed}
    root = Path(__file__).resolve().parents[1]
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=root, timeout=120)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.splitlines()[-1])


def test_the_closure_is_the_same_in_fresh_processes_whatever_was_imported_first(fresh_closure):
    # One process imports nothing first; one is the E0 driver's, one the hunt runner's with the MCP server and the CLI.
    bare = _closure_in_a_fresh_process("1", [])
    driver = _closure_in_a_fresh_process("2", ["benchmarks.driver.e0"])
    runner = _closure_in_a_fresh_process("3", ["openultrasast.mcp", "openultrasast.cli", "openultrasast.hunt.runner"])
    # The instrument: the processes did load different modules of the package before the closure was read.
    assert bare["before"] == [] and len(set(map(tuple, (bare["before"], driver["before"], runner["before"])))) == 3
    assert _UNRELATED in runner["before"]
    assert bare["closure"] == driver["closure"] == runner["closure"] == dict(import_closure.closure_digests())


def _parsed_imports(name, path):
    """Every name a module's import statements name, read by parsing the whole file: the reference for the scan."""
    package = name if path.name == "__init__.py" else name.rpartition(".")[0]
    found = set()
    for node in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            parts = package.split(".")
            base = ".".join([*parts[: len(parts) - node.level + 1], *([node.module] if node.module else [])]) if node.level else node.module
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names if alias.name != "*")
    return found


def test_the_import_scan_finds_every_import_parsing_the_whole_file_finds():
    root = Path(importlib.import_module("openultrasast").__file__).parent
    paths = sorted(root.rglob("*.py"))
    # The instrument: the whole package is read, not an empty tree.
    assert len(paths) > 100
    for path in paths:
        parts = ("openultrasast", *path.relative_to(root).with_suffix("").parts)
        name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        scanned, parsed = import_closure._imported_names(name, path), _parsed_imports(name, path)
        assert parsed <= scanned, (name, sorted(parsed - scanned))
        # A statement written in a string (a script run elsewhere) is read too: it may only name modules that are
        # not this project's, so the closure is the one parsing would give.
        assert not [extra for extra in scanned - parsed if import_closure._module_path(extra)], (name, sorted(scanned - parsed))

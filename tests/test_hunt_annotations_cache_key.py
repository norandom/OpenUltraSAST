"""The cache key: every part of a Joern row's key, and a changed part is a miss."""

import ast
import dataclasses
import hashlib
import importlib
import json
import shutil
import subprocess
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
    _git_in,
    _joern_installation,
    _key_of,
    _run,
    _stored_then_hit,
    _stub_frontends,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import commit_export, engine_session, shared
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
    # the frontend input policy and the operator's JVM options -- the frontend that language names, since a Python
    # build hands joern-parse `--language pythonsrc` (task 2.7) and runs pysrc2cpg alone -- and the heap setting.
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
    # the build language has cases of its own.
    monkeypatch.setattr(engine_session, "_dominant_language", lambda ctx: "python")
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


def _joern_parse_commands(engine):
    return [command for command in engine.commands if command[0].rsplit("/", 1)[-1] == "joern-parse"]


def test_a_python_change_in_a_typescript_majority_tree_hands_joern_parse_its_language(tmp_path, monkeypatch):
    # Task 2.7: two TypeScript files to one Python file, and a change to app.py alone. Without the flag, joern-parse
    # graphs the tree as JavaScript (measured in the image) and the asked file is absent from the graph.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, _, narrow = _mixed_history(tmp_path)
    store = FileStore(tmp_path / "store")
    _, engine, languages = _language_run(monkeypatch, store, root, narrow)
    assert languages == ["python"]
    (parse,) = _joern_parse_commands(engine)
    assert parse[parse.index("--language") + 1] == "pythonsrc", parse


def test_a_change_that_declares_no_language_is_keyed_by_every_frontend(tmp_path, monkeypatch):
    # A change whose diff holds no file of a known language hands the build no language: joern-parse then picks the
    # frontend by the tree's majority, as it did before task 2.7, so every frontend's installation stays in the key.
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
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    assert _key_of(tmp_path, first)["build"]["language"] == ""
    other.write_bytes(b"jssrc2cpg 4.0.625, rebuilt")
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "any frontend can answer an undeclared build, so a changed one must start the engine"
    parse = _joern_parse_commands(engine)
    assert parse and all("--language" not in command for command in parse), engine.commands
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

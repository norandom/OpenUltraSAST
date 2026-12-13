"""A graph for the language of each asked file, once per language of a change (task 2.9; design.md, Amendment 14).

Before task 2.9 the producer built one graph per change, for the changed files' dominant language, so a row of a file
of another language was asked of a graph that could not hold it and read "function not found in graph". The engine
here is scripted at the process edge (`engine_edge._engine_call`) over the real `JoernBackend`: its graph holds what
the frontend that built it reads from the tree it was pointed at, so a row asked of the wrong graph fails as it does
in the image.
"""

import gc
import itertools
import re
import subprocess
import tempfile
from pathlib import Path

from hunt_annotations_fixtures import (
    _CENSUS,
    _IMAGE_DIGEST,
    GO_APP,
    PY_APP,
    TS_VULN_MAIN,
    _cached_tree,
    _Counting,
    _dominance_context,
    _flow_at,
    _joern_installation,
    _key_of,
    _ScriptedEngine,
    _stub_frontends,
    _taint_answer,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, engine_edge, engine_session, shared
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

JS_VULN_MAIN = """const fs = require("fs");

function main(req, res) {
  const name = req.query.name;
  res.send(fs.readFileSync("/var/config/" + name, "utf8"));
}

module.exports = { main };
"""


# The sink line of each fixture file's one function: PY_APP's `download` (4-6), TS_VULN_MAIN's and JS_VULN_MAIN's
# `main` (3-6).
_SINKS = {"app.py": 6, "a.ts": 5, "b.ts": 5, "c.ts": 5, "b.js": 5}
_SCRIPT_SUFFIXES = (".js", ".jsx", ".ts", ".tsx")


def _params(parts):
    """The `--param name=value` pairs of one engine command."""
    return dict(parts[index + 1].split("=", 1) for index, part in enumerate(parts[:-1]) if part == "--param")


class _PerFrontend(_Counting):
    """A counting engine whose graph holds what the frontend that built it reads from the tree it was pointed at:
    jssrc2cpg the JavaScript and TypeScript files, pysrc2cpg the Python files. A question
    about a file is answered with that file's own method (lines 1 to 99) and, when `sinks` names the file, a flow whose
    sink is the line it names. A frontend named in `fail` exits 1. `built` keeps (frontend, tree, command) per build."""

    def __init__(self, sinks=_SINKS, fail=(), **kwargs):
        super().__init__(**kwargs)
        self.sinks = dict(sinks)
        self.fail = set(fail)
        self.built = []
        self.graphs = {}

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        self.invocations += 1
        self.commands.append(parts)
        script = next((part.rsplit("/", 1)[-1] for part in parts if part.endswith(".sc")), "")
        params = _params(parts)
        if not script:
            return self._build(command, parts)
        if script == "census.sc":
            files = self.graphs.get(params["cpgFile"], [])
            return self._fenced(command, {**_CENSUS, "files": str(len(files)), "file_names": files})
        if script == "overlay.sc":
            files = self.graphs.get(params["cpgFile"], [])
            self.census = {**_CENSUS, "files": str(len(files)), "file_names": files}
        if script == "taint.sc":
            sink = self.sinks.get(params["file"])
            flows = [_flow_at(params["file"], sink, params["function"])] if sink else []
            return self._fenced(command, _taint_answer(*flows))
        if script == "dominance.sc":
            return self._fenced(command, _dominance_context([(params["function"], 1, 99)], path=params["file"]))
        return _ScriptedEngine.__call__(self, command, **kwargs)

    def _build(self, command, parts):
        frontend, tree = parts[0].rsplit("/", 1)[-1], Path(parts[2])
        self.built.append((frontend, tree, parts))
        if frontend in self.fail:
            return subprocess.CompletedProcess(command, 1, "", "")
        output = Path(parts[parts.index("--output" if "--output" in parts else "-o") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"cpg")
        suffixes = (".py",) if frontend == "pysrc2cpg" else _SCRIPT_SUFFIXES if frontend == "jssrc2cpg" else ()
        names = [path.relative_to(tree).as_posix() for path in sorted(tree.rglob("*")) if path.is_file()]
        self.graphs[str(output)] = [name for name in names if not name.startswith(".git/") and name.endswith(suffixes)]
        return subprocess.CompletedProcess(command, 0, "", "")


def _rows(monkeypatch, store, root, change, asks, engine):
    """One producer run over one Context, `engine` at the process edge: the rows of `asks` and the Context."""
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    producer = module.joern_producer(store)
    ctx = Context(root, change)
    return [producer.compute(root, change, path, line, ctx) for path, line in asks], ctx


def _frontends(engine):
    return [frontend for frontend, _, _ in engine.built]


def _own_flow(path, row):
    """The row is ok and every flow it holds has its sink in the asked file."""
    assert row["provenance.joern.ok"] is True, (path, row["provenance.joern.reason"])
    flows = row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, (path, flows)
    assert all(f" file {path} line {_SINKS[path]} " in flow for flow in flows), (path, flows)


def _size(*texts):
    return sum(len(text.encode("utf-8")) for text in texts)


def test_a_change_of_one_python_and_several_typescript_files_starts_one_build_per_language(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    scripts = {"a.ts": TS_VULN_MAIN, "b.ts": TS_VULN_MAIN, "c.ts": TS_VULN_MAIN}
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra=scripts)
    engine = _PerFrontend()
    # In the producer's own order (by path), so the Python row falls between TypeScript rows.
    asks = [("a.ts", 3), ("app.py", 4), ("b.ts", 3), ("c.ts", 3)]
    rows, ctx = _rows(monkeypatch, None, root, change, asks, engine)
    # One build per language, each started by the first row of its language; the TypeScript graph is reused after the
    # Python row, and the direct Python frontend is selected for that graph.
    assert _frontends(engine) == ["jssrc2cpg", "pysrc2cpg"], engine.built
    assert sorted(ctx.__dict__[shared._ENGINE_KEY]) == ["javascript", "python"]
    for (path, _), row in zip(asks, rows, strict=True):
        _own_flow(path, row)
        assert row["provenance.joern.exit_status"] == 0, row
    # Each row reports the bytes of the graph that answered it: the three TypeScript files, or app.py alone.
    typescript, python = _size(*scripts.values()), _size(PY_APP)
    assert [row["provenance.joern.bytes_read"] for row in rows] == [typescript, python, typescript, typescript]


def test_rows_of_javascript_and_typescript_files_share_one_build(tmp_path, monkeypatch):
    # jssrc2cpg graphs both, and the backend runs it alike for either declared language: a change with a .ts and a .js
    # row needs one build, not two.
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, TS_VULN_MAIN, name="a.ts", extra={"b.js": JS_VULN_MAIN, "app.py": PY_APP})
    engine = _PerFrontend()
    rows, _ = _rows(monkeypatch, None, root, change, [("a.ts", 3), ("b.js", 3)], engine)
    assert _frontends(engine) == ["jssrc2cpg"], engine.built
    for path, row in zip(("a.ts", "b.js"), rows, strict=True):
        _own_flow(path, row)
        assert row["provenance.joern.bytes_read"] == _size(TS_VULN_MAIN, JS_VULN_MAIN), row


def _build_commands(monkeypatch, tree, language):
    """The commands `JoernBackend.build` issues for `tree` declared as `language`, each one failing at once: the
    backend's own route for the language, every scratch directory named alike."""
    commands = []

    def runner(command, **kwargs):
        commands.append(re.sub(r"ousast-cpg-[^/ ]+", "ousast-cpg-*", " ".join(str(part) for part in command)))
        return subprocess.CompletedProcess(command, 1, "", "")

    cpg_backend.JoernBackend(runner=runner).build(tree, language=language)
    return commands


def test_the_languages_that_share_a_build_are_those_the_backend_builds_alike(tmp_path, monkeypatch):
    # The grouping is read from the backend's per-language tables (`engine_session._build_language`); this test runs the
    # backend itself and fails when its routing and that reading part.
    stubs = tmp_path / "bin"
    stubs.mkdir()
    for name in {"joern", "joern-parse", *cpg_backend._FRONTENDS.values(), *cpg_backend._INTERPRETERS.values()}:
        (stubs / name).write_text("#!/bin/sh\nexit 99\n")
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", str(stubs))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.py").write_text(PY_APP)
    (tree / "a.ts").write_text(TS_VULN_MAIN)
    languages = [*sorted(cpg_backend._FRONTENDS), "go"]
    commands = {language: _build_commands(monkeypatch, tree, language) for language in languages}
    # The instrument: every language the backend names starts a build, and one it does not name is refused by name.
    assert all(commands[language] for language in cpg_backend._FRONTENDS), commands
    assert commands["go"] == []
    for first, second in itertools.combinations(languages, 2):
        alike = engine_session._build_language(first) == engine_session._build_language(second)
        assert alike == (commands[first] == commands[second]), (first, second, commands[first], commands[second])
    # What that reading gives today, said once: one graph for JavaScript and TypeScript, one for C and C++.
    groups: dict[str, set[str]] = {}
    for language in languages:
        groups.setdefault(engine_session._build_language(language), set()).add(language)
    assert groups == {
        "c": {"c", "c_cpp"},
        "go": {"go"},
        "java": {"java"},
        "javascript": {"javascript", "typescript"},
        "php": {"php"},
        "python": {"python"},
    }
    assert engine_session._build_language("ruby") == "ruby", "a language the backend lacks shares no build"


def _python_specs_for_every_language(monkeypatch):
    """Hand every language Python's specs, so a language the backend cannot build still has a question to ask."""
    taint, dominance = shared.taint_specs(language="python"), shared.dominance_specs(language="python")
    monkeypatch.setattr(shared, "taint_specs", lambda **kwargs: taint)
    monkeypatch.setattr(shared, "dominance_specs", lambda **kwargs: dominance)


def test_a_row_whose_language_the_backend_cannot_build_fails_alone(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    _python_specs_for_every_language(monkeypatch)
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra={"tool.go": GO_APP})
    store = FileStore(tmp_path / "store")
    engine = _PerFrontend()
    (python_row, go_row), _ = _rows(monkeypatch, store, root, change, [("app.py", 4), ("tool.go", 1)], engine)
    # The Go build is refused by name before any process starts; the Python build is the only one.
    assert _frontends(engine) == ["pysrc2cpg"], engine.built
    reason = go_row["provenance.joern.reason"]
    assert reason.startswith("engine_build_refused: joern-parse has no frontend named for the declared language 'go'"), reason
    assert go_row["feature.joern.flows"] == "engine did not start"
    assert go_row["provenance.joern.bytes_read"] == 0 and go_row["provenance.joern.exit_status"] is None
    assert go_row["provenance.joern.cache"] == "not_stored"
    _own_flow("app.py", python_row)
    assert python_row["provenance.joern.cache"] == "stored"


def test_a_row_of_a_language_without_specs_fails_alone_and_reports_no_other_rows_engine(tmp_path, monkeypatch):
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra={"tool.go": GO_APP})
    engine = _PerFrontend()
    (python_row, go_row), _ = _rows(monkeypatch, None, root, change, [("app.py", 4), ("tool.go", 1)], engine)
    _own_flow("app.py", python_row)
    assert python_row["provenance.joern.bytes_read"] == _size(PY_APP)
    assert go_row["provenance.joern.reason"] == "language_unsupported"
    assert go_row["feature.joern.flows"] == "language not supported"
    # No engine ran for the Go row: it reports no bytes, exit status or start-up, never the Python session's.
    assert go_row["provenance.joern.bytes_read"] == 0, go_row
    assert go_row["provenance.joern.exit_status"] is None and go_row["provenance.joern.startup_seconds"] == 0.0, go_row
    assert _frontends(engine) == ["pysrc2cpg"]


def test_a_failed_build_of_one_language_fails_only_its_rows_and_is_not_stored(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra={"a.ts": TS_VULN_MAIN})
    store = FileStore(tmp_path / "store")
    asks = [("a.ts", 3), ("app.py", 4)]
    engine = _PerFrontend(fail={"jssrc2cpg"})
    (script, python), _ = _rows(monkeypatch, store, root, change, asks, engine)
    assert script["provenance.joern.reason"] == "engine_exit_1", script
    assert script["provenance.joern.exit_status"] == 1 and script["provenance.joern.bytes_read"] == 0
    assert script["provenance.joern.cache"] == "not_stored"
    # The Python row after it stands on its own build: its exit status and bytes are its session's.
    _own_flow("app.py", python)
    assert python["provenance.joern.exit_status"] == 0 and python["provenance.joern.bytes_read"] == _size(PY_APP)
    assert python["provenance.joern.cache"] == "stored"
    # A second run: the Python row is read back and starts nothing; the TypeScript row is computed again.
    engine = _PerFrontend()
    (script, python), _ = _rows(monkeypatch, store, root, change, asks, engine)
    assert _frontends(engine) == ["jssrc2cpg"], engine.built
    assert python["provenance.joern.cache"] == "hit"
    _own_flow("a.ts", script)
    assert script["provenance.joern.cache"] == "stored"


def test_each_row_is_keyed_by_the_build_that_answers_it_and_a_second_run_starts_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    _joern_installation(tmp_path, monkeypatch)
    jar = tmp_path / "joern-cli" / "frontends" / "jssrc2cpg" / "lib" / "io.joern.jssrc2cpg-4.0.625.jar"
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b"jssrc2cpg 4.0.625")
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra={"a.ts": TS_VULN_MAIN, "b.js": JS_VULN_MAIN})
    store = FileStore(tmp_path / "store")
    asks = [("a.ts", 3), ("app.py", 4), ("b.js", 3)]
    rows, _ = _rows(monkeypatch, store, root, change, asks, _PerFrontend())
    for (path, _), row in zip(asks, rows, strict=True):
        _own_flow(path, row)
        assert row["provenance.joern.cache"] == "stored", row
    builds = {path: _key_of(tmp_path, row)["build"] for (path, _), row in zip(asks, rows, strict=True)}
    # The JavaScript and the TypeScript row are keyed by the one graph that answers both; the Python row by its own.
    assert builds["a.ts"] == builds["b.js"] and builds["a.ts"]["language"] == "javascript", builds
    assert builds["app.py"]["language"] == "python", builds
    identity = cpg_backend.engine_runtime_identity
    assert builds["a.ts"]["engine"] == identity(language="javascript") == identity(language="typescript")
    assert builds["app.py"]["engine"] == identity(language="python") != builds["a.ts"]["engine"]
    assert len({row["provenance.joern.cache_key"] for row in rows}) == 3
    # A second run of the change: every row a hit, no engine invocation, no session and no export.
    engine = _PerFrontend()
    again, ctx = _rows(monkeypatch, store, root, change, asks, engine)
    assert engine.invocations == 0 and [row["provenance.joern.cache"] for row in again] == ["hit"] * 3
    assert shared._ENGINE_KEY not in ctx.__dict__


def test_a_dirty_mixed_checkout_builds_each_language_from_its_working_tree(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra={"a.ts": TS_VULN_MAIN})
    (root / "notes.txt").write_text("an untracked file\n")
    store = FileStore(tmp_path / "store")
    engine = _PerFrontend()
    rows, _ = _rows(monkeypatch, store, root, change, [("a.ts", 3), ("app.py", 4)], engine)
    assert [(frontend, tree) for frontend, tree, _ in engine.built] == [("jssrc2cpg", root), ("pysrc2cpg", root)]
    for path, row in zip(("a.ts", "app.py"), rows, strict=True):
        _own_flow(path, row)
        assert row["provenance.joern.cache"] == "off_dirty_tree"


def test_the_builds_of_one_change_share_one_export_and_leave_nothing_behind(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    _stub_frontends(tmp_path, monkeypatch)
    root, change = _cached_tree(tmp_path, PY_APP, name="app.py", extra={"a.ts": TS_VULN_MAIN})
    engine = _PerFrontend()
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    for path, line in (("a.ts", 3), ("app.py", 4)):
        _own_flow(path, JOERN.compute(root, change, path, line, ctx))
    # Two builds over one export of the commit; a HOME and a graph scratch per session.
    (first, _, _), (second, _, _) = engine.built
    trees = [tree for _, tree, _ in engine.built]
    assert (first, second) == ("jssrc2cpg", "pysrc2cpg") and trees[0] == trees[1], engine.built
    assert trees[0].parent == scratch and trees[0].name.startswith("ousast-export-"), trees
    held = sorted(entry.name.rsplit("-", 1)[0] for entry in scratch.iterdir())
    assert held == ["ousast-cpg", "ousast-cpg", "ousast-export", "ousast-home", "ousast-home"], held
    del ctx
    gc.collect()
    assert sorted(entry.name for entry in scratch.iterdir()) == [], "a session or the export outlived the change"

"""The engine session's closed input set: the constructed engine environment."""

import gc
import os
import tempfile
from pathlib import Path

import pytest
from hunt_annotations_fixtures import (
    _DOMINANCE_ROWS,
    _FLOW,
    _IMAGE_DIGEST,
    _INVENTORY,
    _TWO_FILE_CENSUS,
    _TWO_FILE_DOMINANCE,
    PY_APP,
    _answers,
    _cached_tree,
    _Counting,
    _CountingAnswers,
    _features,
    _key_of,
    _run,
    _stored_then_hit,
    _stub_python_frontends,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import engine_edge, engine_session, shared
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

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
    real_call = engine_edge._engine_call
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    _noisy(monkeypatch)
    store = FileStore(tmp_path / "store")
    monkeypatch.setattr(engine_edge, "_engine_call", _answers())
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    _stub_python_frontends(root, monkeypatch)
    ctx = Context(root, change)
    row = module.joern_producer(store).compute(root, change, "app.py", 4, ctx)
    assert row["provenance.joern.cache"] == "stored", row
    # The sessions of the change, by build language (task 2.9): this change's one row is Python.
    session = ctx.__dict__[shared._ENGINE_KEY]["python"]
    # The session's own runner, over the real process edge: a child process, not a scripted engine.
    monkeypatch.setattr(engine_edge, "_engine_call", real_call)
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
    assert added <= set(engine_session._ENGINE_PASSED), sorted(added - set(engine_session._ENGINE_PASSED))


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

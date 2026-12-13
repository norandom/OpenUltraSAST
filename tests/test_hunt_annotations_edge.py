"""The process edge of the joern producer: process groups, timeouts, encodings and the meter."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from hunt_annotations_fixtures import _FLOW, _joern_row, _ScriptedEngine, _stub_python_frontends

from openultrasast.hunt.annotations import engine_edge, shared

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
            engine_edge._engine_call(command, capture_output=True, text=True, timeout=1, check=False)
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
            engine_edge._engine_call(command, capture_output=True, text=True, timeout=1, check=False)
        child = int(pidfile.read_text().strip())
        deadline = time.monotonic() + 5
        while _alive(child) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not _alive(child), "a SIGTERM-ignoring child survived the timeout"
    finally:
        if child is not None and _alive(child):
            os.kill(child, signal.SIGKILL)


def test_a_completed_engine_call_returns_its_exit_and_output(tmp_path):
    done = engine_edge._engine_call(["sh", "-c", "echo out; echo err >&2; exit 3"], capture_output=True, text=True, timeout=30, check=False)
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
    _stub_python_frontends(tmp_path, monkeypatch)
    engine = _RecordingEngine(taint=[_FLOW])
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert row["provenance.joern.ok"] is True
    assert engine.calls
    for kwargs in engine.calls:
        env = kwargs.get("env")
        assert env is not None, "an engine invocation ran without the backend's JVM environment"
        assert "-Xmx1536m" in env["JAVA_TOOL_OPTIONS"]


# A parent Python whose locale is C and whose UTF-8 mode is off: an ASCII file system encoding. The engine is asked
# about functions and paths that carry non-ASCII letters, and prints them back.
_EDGE_HARNESS = r"""
import json
import os
import sys

from openultrasast.hunt.annotations import engine_edge

word = "t\u00e9l\u00e9charger"
os.mkdir(os.path.join(os.fsencode(sys.argv[1]), "dossier-\u00e9".encode("utf-8")))
child = (
    "import os, sys; sys.stdout.buffer.write("
    "os.fsencode(sys.argv[1]) + b'|' + os.fsencode(os.getcwd()) + b'|' + 'r\\u00e9ponse'.encode('utf-8'))"
)
env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}
result = {"filesystem": sys.getfilesystemencoding(), "utf8_mode": sys.flags.utf8_mode}
try:
    done = engine_edge._engine_call(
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
    meter = engine_edge._EngineMeter()
    with pytest.raises(subprocess.SubprocessError):
        meter.runner(["sh", "-c", "printf 'caf\\351'"], timeout=30)
    assert meter.outcomes == ["undecodable"]
    assert engine_edge._failure_reason(meter) == "engine_undecodable"
    assert shared._cause_statement("engine_undecodable") == "engine did not start"

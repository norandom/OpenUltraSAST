"""The process edge of the Joern producer and the instrument that meters every engine invocation.

The instrument (Requirement 2.4, 2.5, 2.6): every engine invocation goes through one metered
runner between `JoernBackend` and the process boundary, so the record holds the engine's exit
status, the start-up seconds (the once-per-revision work: the frontend build and the census that
proves the graph) apart from the query seconds (this row's taint and dominance questions), the
Joern version of the installation the backend invokes, and the source bytes read, measured as the
bytes of the files the graph's own census lists. The image digest comes from the environment
(`OUSAST_ENGINE_IMAGE_DIGEST`), set by whoever runs the driver inside the shipped image; E0 and E1
are the ones that refuse a Joern result carrying no digest. Zero source bytes or a nonzero engine
exit marks the annotation failed and puts the cause statement in place of the result, never an
empty column. The export of the keyed commit (`commit_export`) is no engine invocation and goes
through no meter: its time is in no row column, neither the start-up seconds nor the query seconds.

The metered runner is the backend's injected-runner path, which on its own neither isolates the
process group nor sets the JVM environment. So `_engine_call` is the real process edge and does
both itself: each command starts in its own process group with the constructed engine environment
(`engine_session`; `JAVA_TOOL_OPTIONS` carries the heap, read by the forked worker JVM that the `-J` flag never
reaches), and on a timeout the whole group is killed before the timeout is re-raised, so no JVM
outlives the row that gave up on it. The kill is the backend's SIGTERM-then-SIGKILL, followed by an
unconditional SIGKILL to the group: the backend's helper stops once the leader is reaped, and a child
that ignores SIGTERM would outlive it. Neither side of the edge follows this process's locale: the
arguments, the working directory and the environment go over as UTF-8 bytes, and the output is read
as strict UTF-8 ("engine_undecodable" when it is not).

This couples the producer to two private names of `cpg/backend.py`, used as they are rather than
copied: `_terminate_group` (the group kill, here) and `JoernBackend._jvm_env` (the JVM environment,
`engine_session`). A change to either there changes this producer's process edge; renaming either breaks
the import or the attribute lookup at once, which the unit tests of the process edge exercise.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import time
from collections.abc import Callable, Sequence
from typing import Any

from ...cpg.backend import _terminate_group

_QUERY_SCRIPTS = frozenset({"taint.sc", "dominance.sc"})


def _wire(value: str | bytes | os.PathLike[str]) -> bytes:
    """An argument, a working directory or an environment entry as the bytes the child receives: UTF-8, whatever
    the parent's locale. A name Python could not decode from the file system (held as surrogates) goes back as the
    bytes it was."""
    if isinstance(value, bytes):
        return value
    return os.fspath(value).encode("utf-8", "surrogateescape")


def _engine_call(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    """The process edge: the one place a JVM is started. Tests replace it with a scripted engine.

    `joern` and `joern-parse` are shell scripts that start a JVM, and `joern --script` forks a second
    one; killing the script alone leaves both running with their heap. So the command gets its own
    process group, and on a timeout (or any interruption) the whole group is killed -- with the
    backend's own `_terminate_group` -- before the exception goes on. Reads `timeout`, `cwd` and
    `env` from the keyword arguments the backend's runner call passes; output is always captured
    as text.

    Neither side of the edge follows the parent's locale: the arguments, the working directory and the
    environment are handed over as UTF-8 bytes (`_wire`), so a function named with a non-ASCII letter
    reaches the engine from a parent whose file system encoding is ASCII, and the output is decoded as
    strict UTF-8 -- the engine runs under the pinned UTF-8 locale -- so bytes that are not UTF-8 raise
    rather than turn into replacement characters inside an answer.
    """
    cwd, env = kwargs.get("cwd"), kwargs.get("env")
    process = subprocess.Popen(  # noqa: S603 -- the command is built by the backend, never from user input
        [_wire(part) for part in command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="strict",
        cwd=None if cwd is None else _wire(cwd),
        env=None if env is None else {_wire(name): _wire(value) for name, value in env.items()},
        start_new_session=True,  # its own process group, so the JVMs die with the script
    )
    try:
        stdout, stderr = process.communicate(timeout=kwargs.get("timeout"))
    except BaseException:
        _terminate_group(process)
        # `_terminate_group` returns once the leader is reaped, which can leave a child that
        # ignored SIGTERM running; the group id outlives its leader while any member lives.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise
    finally:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


class _EngineOutputUndecodable(subprocess.SubprocessError):
    """The engine printed bytes that are not UTF-8, under a locale and JVM encodings pinned to UTF-8: no answer."""


class _EngineMeter:
    """Every engine invocation's outcome and wall time, classified as start-up or query.

    The meter is the runner handed to `JoernBackend`, so it sits between the backend and the
    process boundary: the backend calls `runner(command, ...)`, the meter delegates to
    `_engine_call` with the session's constructed environment and records what came back. The outcomes
    are kept in order ("ok", "exit_<status>", "timeout"), so a row's failure is read from its own
    invocations, never from an earlier row's. A timeout is recorded and re-raised -- the backend
    turns it into no result, and the recorded outcome is what tells the producer which failure
    that was. Start-up is the once-per-revision work (the frontend build, the overlays, the census
    that proves the graph); query is the per-function taint and dominance work. Output that is not
    UTF-8 is recorded as "undecodable" and handed to the backend as a failed process
    (`_EngineOutputUndecodable`), which it reads as no result, as it reads a timeout.
    """

    def __init__(self, environment: Callable[[], dict[str, str]] | None = None) -> None:
        self.environment = environment
        self.exit_status: int | None = None
        self.outcomes: list[str] = []
        self.startup_seconds = 0.0
        self.query_seconds = 0.0

    def runner(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if self.environment is not None and "env" not in kwargs:
            kwargs["env"] = self.environment()
        started = time.perf_counter()
        try:
            completed = _engine_call(command, **kwargs)
        except subprocess.TimeoutExpired:
            self.outcomes.append("timeout")
            raise
        except UnicodeDecodeError as error:
            self.outcomes.append("undecodable")
            raise _EngineOutputUndecodable(str(error)) from error
        finally:
            seconds = time.perf_counter() - started
            if _is_query(command):
                self.query_seconds += seconds
            else:
                self.startup_seconds += seconds
        self.outcomes.append("ok" if completed.returncode == 0 else f"exit_{completed.returncode}")
        self.exit_status = completed.returncode
        return completed


def _is_query(command: Sequence[str]) -> bool:
    """Is this invocation one of the per-function questions, rather than the session's start-up work?"""
    return any(str(part).rsplit("/", 1)[-1] in _QUERY_SCRIPTS for part in command)


def _failure_reason(meter: _EngineMeter, since: int = 0, refused: str = "") -> str:
    """Why the engine delivered nothing, from the instrument's account of the invocations since `since`.

    The last failed invocation of this piece of work decides: a timeout is named as one; a build
    the backend refused by name keeps the backend's own words (an interpreter that cannot read the
    tree exits nonzero, and "engine_exit_3" would hide what it said); otherwise the exit status.
    """
    failures = [outcome for outcome in meter.outcomes[since:] if outcome != "ok"]
    last = failures[-1] if failures else None
    if last == "timeout":
        return "engine_timeout"
    if refused:
        return f"engine_build_refused: {refused}"
    if last is not None:
        return f"engine_{last}"
    if not meter.outcomes:
        return "engine_did_not_start"
    return "engine_failure"

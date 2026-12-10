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

The real cause of a failed call (task 4.4 part b; design.md, Amendment 18). Every one of the nine failed engine
sessions of the first E0 run was a resource limit, and the exit status could not say so: a JVM out of heap, a
frontend killed by the cgroup's OOM killer, astgen killed by the kernel at the container limit, all exit 1. So the
meter reads each failed call's own evidence: its output (`java.lang.OutOfMemoryError`, the shell's "Killed"), its
exit status (137, or -9: killed by signal 9), and the cgroup's `memory.events` `oom_kill` count, read before and
after the call where the file can be read (`_oom_kills`). Memory exhaustion is the outcome "out_of_memory" and the
reason "engine_out_of_memory"; a timeout stays a timeout, and any other failure keeps its exit status. Each failed
call keeps the line of its output that names the cause (`_recorded_line`: found in the whole output, bounded, its
absolute paths cut, so no scratch path reaches a reason), and the reason carries it after its code. A call that exited
0 while the OOM killer ended a process of the cgroup is no answer either: jssrc2cpg goes on after astgen is killed,
and its graph can miss every file astgen never wrote. A timed-out or undecodable call has no exit status of its own,
so the meter records none, never the previous call's. A kill by signal 9 is memory only where the count says so or
cannot say: where it was read and did not rise, the kill came from outside the OOM killer, and the call is "killed"
(reason "engine_killed", stated "engine did not start") with its exit status kept. The JVM's own
`java.lang.OutOfMemoryError` is memory whatever the count says: the heap is the JVM's limit, not the cgroup's.

One call decides a failure (review round 2 of task 4.4 part b). The reason, the statement it maps to, the line it keeps
and the exit status a row reports all come from the decisive call (`_decisive_call`), never mixed from two: a build's
is its last invocation, the one after which the backend gave up, and a question's is its own call. A call that failed
before a build's last one is one the backend recovered from (joern-parse timed out, the direct frontend build worked),
and names nothing. When the decisive call exited 0 and the backend could not use what it made (a frontend that wrote no
graph, an overlay step that saved none), the reason is the backend's refusal by name, else "engine_failure", beside
that call's exit status 0. `_failure_reason` derives the reason and the row's exit status together (`_decided`).

This couples the producer to private names of `cpg/backend.py`, used as they are rather than copied:
`_terminate_group` (the group kill, here), `_cause_line` and `_names_memory_exhaustion` (the line that names a
failure's cause, here), and `JoernBackend._jvm_env` (the JVM environment, `engine_session`). A change to any of them
there changes this producer's process edge; renaming one breaks the import or the attribute lookup at once, which
the unit tests of the process edge exercise.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from ...cpg.backend import _cause_line, _names_memory_exhaustion, _terminate_group

_QUERY_SCRIPTS = frozenset({"taint.sc", "dominance.sc"})
# Where this process's cgroup (v2) is named, and where its `memory.events` lies (`_oom_kills`).
_PROC_CGROUP = Path("/proc/self/cgroup")
_CGROUP_ROOT = Path("/sys/fs/cgroup")
# A process killed by signal 9: a shell reports 137, Python's own child reads -9.
_KILLED_STATUSES = frozenset({137, -signal.SIGKILL})
# The evidence named when no line of the output names it.
_OOM_KILL_ROSE = "memory.events oom_kill rose during the call"
# What the JVM prints when its own heap runs out, in each form `_names_memory_exhaustion` reads.
_JVM_OUT_OF_MEMORY = "java.lang.OutOfMemoryError"
# The outcomes of a call ended from outside its own work (its ceiling, the memory limit, a signal): each is named as
# itself, never behind a refusal of the backend that followed from it.
_ENDED_FROM_OUTSIDE = frozenset({"timeout", "out_of_memory", "killed"})
# How long a recorded cause line may be, and what stands in for an absolute path in it (a scratch directory, an
# export under TMPDIR): the reason of a row does not depend on where the engine's temporary files were.
_LINE_WIDTH = 200
_ABSOLUTE_PATH = re.compile(r"(?<![\w.$/-])/[^\s'\"`()\[\]{},;|]+")
_PATH_STANDS_IN = "(path)"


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


class _EngineOutOfMemory(subprocess.SubprocessError):
    """The call exited 0 while the cgroup's OOM killer ended a process of it: its output is no answer."""


class _EngineMeter:
    """Every engine invocation's outcome and wall time, classified as start-up or query.

    The meter is the runner handed to `JoernBackend`, so it sits between the backend and the
    process boundary: the backend calls `runner(command, ...)`, the meter delegates to
    `_engine_call` with the session's constructed environment and records what came back. The outcomes
    are kept in order ("ok", "exit_<status>", "out_of_memory", "killed", "timeout", "undecodable"), each beside the
    line that names its cause (`causes`) and its own exit status (`statuses`), so a row's failure is read from one
    of its own invocations (`_decisive_call`), never from an earlier row's. A timeout is recorded and re-raised --
    the backend turns it into no result, and the recorded outcome is what tells the producer which failure that
    was. Start-up is the once-per-revision work (the frontend build, the overlays, the census that proves the
    graph); query is the per-function taint and dominance work. Output that is not UTF-8 is recorded as
    "undecodable" and handed to the backend as a failed process (`_EngineOutputUndecodable`), which it reads as no
    result, as it reads a timeout; so is a call that exited 0 while the OOM killer struck (`_EngineOutOfMemory`).

    `exit_status` is what a row reports: the last call's own as each call is recorded, or None when that call was
    killed at its ceiling or printed what cannot be read; once a piece of work has failed, its decisive call's, set
    by `_failure_reason` with the reason it reports. Never an earlier call's.
    """

    def __init__(self, environment: Callable[[], dict[str, str]] | None = None) -> None:
        self.environment = environment
        self.exit_status: int | None = None
        self.outcomes: list[str] = []
        self.causes: list[str] = []
        self.statuses: list[int | None] = []
        self.startup_seconds = 0.0
        self.query_seconds = 0.0

    def runner(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if self.environment is not None and "env" not in kwargs:
            kwargs["env"] = self.environment()
        started, kills = time.perf_counter(), _oom_kills()
        try:
            completed = _engine_call(command, **kwargs)
        except subprocess.TimeoutExpired:
            self._record("timeout", None)
            raise
        except UnicodeDecodeError as error:
            self._record("undecodable", None)
            raise _EngineOutputUndecodable(str(error)) from error
        finally:
            seconds = time.perf_counter() - started
            if _is_query(command):
                self.query_seconds += seconds
            else:
                self.startup_seconds += seconds
        outcome, cause = _classified(completed, _rose(kills, _oom_kills()))
        self._record(outcome, completed.returncode, cause)
        if outcome != "ok" and completed.returncode == 0:
            raise _EngineOutOfMemory(cause)
        return completed

    def _record(self, outcome: str, exit_status: int | None, cause: str = "") -> None:
        self.outcomes.append(outcome)
        self.causes.append(cause)
        self.statuses.append(exit_status)
        self.exit_status = exit_status


def _oom_kills() -> int | None:
    """How many processes of this process's cgroup the OOM killer has ended: `oom_kill` in the cgroup v2
    `memory.events`, or None where it cannot be read (no cgroup v2, no memory controller, no such entry).

    The engine's processes are this process's children and stay in its cgroup, so a count that rose during a call
    says the kernel ended one of them, or another process of the same cgroup, for memory. Inside the shipped image's
    container the cgroup is the container's own (`0::/`); on a host it is the session's scope.
    """
    try:
        hierarchy = next((entry[3:] for entry in _PROC_CGROUP.read_text().splitlines() if entry.startswith("0::")), None)
        if hierarchy is None:
            return None
        events = (_CGROUP_ROOT / hierarchy.lstrip("/") / "memory.events").read_text()
    except (OSError, ValueError):
        return None
    counts = {name: value for name, _, value in (entry.partition(" ") for entry in events.splitlines())}
    count = counts.get("oom_kill", "").strip()
    return int(count) if count.isdigit() else None


def _rose(before: int | None, after: int | None) -> bool | None:
    """Did the cgroup's OOM-kill count rise during the call? None when it could not be read before or after it."""
    if before is None or after is None:
        return None
    return after > before


def _classified(completed: subprocess.CompletedProcess[str], rose: bool | None) -> tuple[str, str]:
    """A completed call's outcome and the line that names its cause.

    Only a failed call is read for memory, and a call during which the OOM killer struck (`rose`). The JVM's own
    `java.lang.OutOfMemoryError` is "out_of_memory" whatever the count says. A count that rose is "out_of_memory", with
    the output's kill line ("Killed", a launcher's "exit code was 137") or else the count as the evidence. A kill by
    signal 9 with no rise is read by `_killed`. Any other nonzero exit keeps its status. The line is the output's own
    when one names the cause (`_cause_line`), else the evidence.
    """
    if completed.returncode == 0 and not rose:
        return "ok", ""
    text = f"{completed.stderr or ''}\n{completed.stdout or ''}"
    heap = _heap_line(text)
    if heap:
        return "out_of_memory", _recorded_line(heap)
    line = _cause_line(text)
    if rose:
        return "out_of_memory", _recorded_line(line) if _names_memory_exhaustion(line) else _OOM_KILL_ROSE
    return _killed(completed.returncode, line, rose) or (f"exit_{completed.returncode}", _recorded_line(line))


def _heap_line(text: str) -> str:
    """The first line of the output in which the JVM says its own heap ran out, or ""."""
    lines = (line.strip() for line in text.splitlines())
    return next((line for line in lines if _JVM_OUT_OF_MEMORY in line and _names_memory_exhaustion(line)), "")


def _killed(status: int, line: str, rose: bool | None) -> tuple[str, str] | None:
    """A call killed by signal 9 and no JVM heap line: the shell's "Killed", a launcher's "exit code was 137", or the
    exit status 137 or -9 itself. None for any other failure.

    Where the cgroup's count was read and did not rise (`rose` False), the kill came from outside the OOM killer: the
    outcome is "killed", the exit status stays. Where it could not be read (`rose` None), the kill is read as memory, as
    it was before the count was read at all.
    """
    if _names_memory_exhaustion(line):
        evidence = _recorded_line(line)
    elif status in _KILLED_STATUSES:
        evidence = f"killed by signal 9 (exit status {status})"
    else:
        return None
    return ("killed" if rose is False else "out_of_memory"), evidence


def _recorded_line(line: str) -> str:
    """A cause line as a reason carries it: every absolute path cut to `(path)`, at most `_LINE_WIDTH` characters."""
    return _ABSOLUTE_PATH.sub(_PATH_STANDS_IN, line)[:_LINE_WIDTH]


def _is_query(command: Sequence[str]) -> bool:
    """Is this invocation one of the per-function questions, rather than the session's start-up work?"""
    return any(str(part).rsplit("/", 1)[-1] in _QUERY_SCRIPTS for part in command)


def _failure_reason(meter: _EngineMeter, since: int = 0, refused: str = "", *, question: bool = False) -> str:
    """Why the engine delivered nothing, read from the decisive call of this piece of work alone (`_decisive_call`).

    `since` is where a question's own calls start (`question`); a build is the session's start-up, and its census the
    last of it. `refused` is the backend's own words for a build it refused. The row's exit status is set here, from
    the same call as the reason (`meter.exit_status`, `_decided`), so the two are never mixed from two calls.
    """
    reason, meter.exit_status = _decided(meter, since, refused, question)
    return reason


def _decisive_call(meter: _EngineMeter, since: int, question: bool) -> int | None:
    """The one call whose outcome a failed piece of work reports, or None when the piece started none.

    A build's decisive call is the last call the meter holds: the one after which the backend gave up, since a session
    starts nothing after its build fails, nor after the census of its graph, the last call of the start-up, fails. A
    call that failed before it was one the backend recovered from and names nothing. A question's decisive call is its
    own, from `since` on: of its calls (one per shard of a sharded graph), the last that failed, else the last.
    """
    if not question:
        return len(meter.outcomes) - 1 if meter.outcomes else None
    own = range(since, len(meter.outcomes))
    failed = [index for index in own if meter.outcomes[index] != "ok"]
    return failed[-1] if failed else (own[-1] if own else None)


def _decided(meter: _EngineMeter, since: int, refused: str, question: bool) -> tuple[str, int | None]:
    """The reason and the exit status of a failed piece of work, both from its decisive call.

    A call ended from outside its own work names itself: "engine_timeout" (no exit status), "engine_out_of_memory" and
    "engine_killed", each with its line. Any other failed call is the backend's refusal by name when there is one (an
    interpreter that cannot read the tree exits nonzero, and "engine_exit_3" would hide what it said), with the call's
    line, else "engine_<outcome>" with its line. A decisive call that exited 0 made what the backend could not use: its
    refusal by name, or "engine_failure", beside exit status 0. With no call: the refusal, else "engine_failure" when
    the meter holds any call, else "engine_did_not_start"; no exit status.
    """
    refusal = f"engine_build_refused: {refused}" if refused else ""
    index = _decisive_call(meter, since, question)
    if index is None:
        return refusal or ("engine_failure" if meter.outcomes else "engine_did_not_start"), None
    outcome, line, status = meter.outcomes[index], meter.causes[index], meter.statuses[index]
    if outcome == "ok":
        return refusal or "engine_failure", status
    if refusal and outcome not in _ENDED_FROM_OUTSIDE:
        return refusal + (f" ({line})" if line else ""), status
    return f"engine_{outcome}" + (f": {line}" if line else ""), status

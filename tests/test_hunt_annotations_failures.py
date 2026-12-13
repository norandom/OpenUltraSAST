"""Engine failures named by their real cause (dspy-driver task 4.4 part b; design.md, Amendment 18).

The engine's output below is the real text of the first E0 run and its replays (2026-12-07; the diagnosis `sessions.md`
and the logs under `engine-replays/`, kept beside the E0 record outside the repository): a frontend JVM out of its 2 GB
heap, a frontend child killed by the cgroup's OOM killer ("Killed"), the kernel killing astgen at the container limit,
the overlay step out of heap and exiting 1, a census killed at the query ceiling. Where a test needs a variant (the
output cut before a later line, a line repeated to bury the cause), the comment says so; no line is made up.

What the diagnosis found and these tests hold: every one of the nine failed sessions of the first run was a resource
limit, and each one read "engine did not start" or "engine timed out" with an exit status that did not say which; the
exception line was cut from every log (the last 400 characters, the first four lines); a timeout row carried the exit
status of an earlier call; and a failed overlay step left a raw graph whose census then ran into the query ceiling.
"""

import os
import subprocess

import pytest
from hunt_annotations_fixtures import (
    _FLOW,
    _IMAGE_DIGEST,
    PY_APP,
    TWO_HANDLERS,
    _Answering,
    _ask,
    _cached_tree,
    _dominance_context,
    _joern_row,
    _ScriptedEngine,
    _SequencedEngine,
    _stub_frontends,
    _taint_answer,
    repository,
)

from openultrasast.cpg.backend import BEGIN, END
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, JOERN_CAUSES, engine_edge, shared
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

# ---- the engine's own words, from the first E0 run (2026-12-07) ----

_BANNER = "Picked up JAVA_TOOL_OPTIONS: -Xmx2048m -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8"

# vibe-trading 9e4b, `joern-parse --language pythonsrc` (replay 3, call 0, and run1.log): the frontend ran out of its
# 2 GB heap in the Python post-processing passes and exited 1. Its stderr held 772 lines and the OutOfMemoryError line
# sat 700 lines above the end, behind stack frames: the four frames of run1.log's tail are repeated to put it there.
_JOERN_PARSE_FRAMES = (
    "\tat io.joern.joerncli.JoernParse$$$Lambda/0x00007f8df40f2950.apply(Unknown Source)",
    "\tat scala.util.Success.flatMap(Try.scala:244)",
    "\tat io.joern.joerncli.JoernParse$.run$$anonfun$2(JoernParse.scala:88)",
    "\tat io.joern.joerncli.JoernParse$.run(JoernParse.scala:87)",
)
_HEAP_LINE = 'Exception in thread "main" java.lang.OutOfMemoryError: Java heap space'
_HEAP_STDERR = (
    "\n".join(
        [
            _BANNER,
            'tbl["Symbol"].astype(str).str',
            "measured.pct_change(fill_method = None).replace([np.inf, -np.inf], 0.0)",
            'panel["close"].pct_change(fill_method = None)',
            _HEAP_LINE,
            *(_JOERN_PARSE_FRAMES * 175),
        ]
    )
    + "\n"
)
_JOERN_PARSE_STDOUT = """Invoking CPG generator in a separate process. Note that the new process will consume additional memory.
If you are importing a large codebase (and/or running into memory issues), please try the following:
1) exit joern
2) invoke the frontend: /opt/joern-cli/pysrc2cpg -J-Xmx2048m /scratch/export -o /scratch/ousast-cpg-jnyuhyk4/cpg.bin
3) start joern, import the cpg: `importCpg("path/to/cpg")`
=======================================================================================================

[+] Applying default overlays
"""

# mage-ai a8c9 in E0 (run1.log): joern-parse's frontend was killed by the cgroup's OOM killer, and the shell reported
# the SIGKILL as "Killed"; joern-parse exited 1. Its stderr held 96 WARN lines of this kind before it.
_KILLED_STDERR = (
    "\n".join(
        [
            _BANNER,
            *(
                (
                    "2026-12-07 15:08:54.381 WARN  RecoverForPythonFile      Unhandled field structure (BLOCK,tmp3 = "
                    "self.df[self.arguments[0]].str",
                    "self.df[self.arguments[0]].str.split(separator)),(FIELD_IDENTIFIER,str) @ "
                    "mage_ai/data_cleaner/transformer_actions/udf/string_split.py#L10",
                )
                * 48
            ),
            "Killed",
        ]
    )
    + "\n"
)

# trigger.dev 7b2c, `jssrc2cpg` (replay 1, call 0): astgen grew to 4 GB and the kernel's OOM killer killed it at the
# 4 GiB container limit (memory.events oom_kill 0 -> 1); jssrc2cpg went on with the ASTs already written, ran out of its
# own heap and exited 1. `_ASTGEN_BEFORE_HEAP` is its stderr cut before the heap lines: what names no memory at all.
_ASTGEN_BEFORE_HEAP = (
    "\n".join(
        [
            _BANNER,
            "2026-12-07 20:14:22.357 ERROR AstGenRunner              \t- running astgen failed!",
            "java.lang.RuntimeException: Retrieving types /scratch/export/apps/supervisor/src/backpressure/"
            "backpressureMonitor.ts : undefined is not an object (evaluating 'r.flags')",
            "2026-12-07 20:14:35.701 WARN  AstCreationPass           Failed to process 'packages/core/src/v3/inputStreams/manager.ts'",
            "ujson.Value$InvalidData: Expected ujson.Obj (data: null)",
        ]
    )
    + "\n"
)
_ASTGEN_STDERR = (
    _ASTGEN_BEFORE_HEAP
    + "\n".join(
        [
            "java.lang.OutOfMemoryError",
            "Caused by: java.lang.OutOfMemoryError: Java heap space",
            "\tat java.base/java.util.concurrent.ForkJoinPool.scan(ForkJoinPool.java:1843)",
            "\tat java.base/java.util.concurrent.ForkJoinPool.runWorker(ForkJoinPool.java:1808)",
            "\tat java.base/java.util.concurrent.ForkJoinWorkerThread.run(ForkJoinWorkerThread.java:188)",
        ]
    )
    + "\n"
)
_RETRIEVING_TYPES = "java.lang.RuntimeException: Retrieving types (path) : undefined is not an object (evaluating 'r.flags')"

# vibe-trading 9e4b, `joern --script overlay.sc` (replay 3, call 2): the overlay step ran out of heap after 437 s and
# exited 1; the launcher's last line is on stdout.
_SCRIPT_RUNNER_EXIT_1 = "replpp.scripting.ScriptRunner$: error while invoking replpp.scripting.NonForkingScriptRunner: exit code was 1"


def _overlay_stderr(scratch, cause):
    return (
        "\n".join(
            [
                _BANNER,
                _BANNER,
                "executing /venv/lib/python3.12/site-packages/openultrasast/cpg/queries/overlay.sc with "
                f"params=Map(cpgFile -> {scratch}/cpg.bin)",
                f"Creating project `cpg.bin` for CPG at `{scratch}/cpg.bin`",
                "Creating working copy of CPG to be safe",
                f"Loading base CPG from: {scratch}/workspace/cpg.bin/cpg.bin.tmp",
                "Adding default overlays to base CPG",
                "The graph has been modified. You may want to use the `save` command to persist changes to disk.  All changes "
                "will also be saved collectively on exit",
                cause,
                "\tat replpp.shaded.mainargs.Invoker$.$anonfun$2(Invoker.scala:68)",
                "\tat replpp.shaded.mainargs.Result.flatMap(Result.scala:13)",
                "\tat replpp.shaded.mainargs.Invoker$.invoke0(Invoker.scala:67)",
            ]
        )
        + "\n"
    )


_OVERLAY_STDOUT = (
    "93820 ms io.joern.dataflowengineoss.passes.reachingdef.ReachingDefPass\n"
    "174496 ms io.joern.x2cpg.frontendspecific.pysrc2cpg.PythonTypeRecovery\n" + _SCRIPT_RUNNER_EXIT_1 + "\n"
)
# The two scratch directories of the overlay steps that failed this way in E0 (run1.log, mage-ai and langflow).
_OVERLAY_OOM_STDERR = _overlay_stderr("/scratch/ousast-cpg-dgbun_uc", "java.lang.OutOfMemoryError: Java heap space")
_OTHER_OVERLAY_OOM_STDERR = _overlay_stderr("/scratch/ousast-cpg-n0tinjrf", "java.lang.OutOfMemoryError: Java heap space")
# An overlay step that failed for no lack of memory: Joern refusing its own dataflow overlay on a php2cpg graph
# (measured on Paid Memberships Pro, `cpg/backend.py`, `_CLOSURE`).
_ASSERTION = "java.lang.AssertionError: Iterable was expected to have exactly one element, but it has 2."
_OVERLAY_ASSERTION_STDERR = _overlay_stderr("/scratch/ousast-cpg-jnyuhyk4", _ASSERTION)
# A question's JVM out of heap: the same launcher, the same JVM line (its script and parameters differ, not its cause).
_QUESTION_HEAP = _overlay_stderr("/scratch/ousast-cpg-haz2w4ck", "java.lang.OutOfMemoryError: Java heap space")

_REFUSED = "engine_build_refused: the overlay step failed, so the raw graph is not used"


@pytest.fixture(autouse=True)
def _no_cgroup(monkeypatch):
    """The cgroup's OOM-kill counter as unreadable, unless a test says otherwise: a host OOM kill in the test runner's
    own cgroup must not decide a test."""
    monkeypatch.setattr(engine_edge, "_oom_kills", lambda: None, raising=False)


# ---- the meter: one call, its outcome, its cause line ----


def _meter_over(monkeypatch, outcome, kills=(None, None)):
    """A meter whose one engine call comes back as `outcome` (a CompletedProcess, or an exception to raise), with the
    cgroup's OOM-kill counter reading `kills` before and after it."""
    counts = iter(kills)
    monkeypatch.setattr(engine_edge, "_oom_kills", lambda: next(counts), raising=False)

    def call(command, **kwargs):
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(engine_edge, "_engine_call", call)
    return engine_edge._EngineMeter()


def _done(status, stdout="", stderr=""):
    return subprocess.CompletedProcess(["/opt/joern-cli/joern-parse"], status, stdout, stderr)


_KILLED_THEN_HEAP = _KILLED_STDERR + _HEAP_LINE + "\n"  # a variant: "Killed" printed above the JVM's own heap line


@pytest.mark.parametrize(
    ("completed", "kills", "reason"),
    [
        # The heap: the JVM's own line, found 700 lines above the end of stderr. The JVM's heap is not the cgroup's
        # memory, so its line is memory whatever the cgroup's OOM-kill count says.
        (_done(1, _JOERN_PARSE_STDOUT, _HEAP_STDERR), (None, None), f"engine_out_of_memory: {_HEAP_LINE}"),
        (_done(1, _JOERN_PARSE_STDOUT, _HEAP_STDERR), (4, 4), f"engine_out_of_memory: {_HEAP_LINE}"),
        # A child killed by signal 9, as the shell reports it: memory when the count rose, and when it cannot be read
        # (the reading before the count was read at all); a kill from outside when it can be read and did not rise.
        (_done(1, "", _KILLED_STDERR), (None, None), "engine_out_of_memory: Killed"),
        (_done(1, "", _KILLED_STDERR), (5, 6), "engine_out_of_memory: Killed"),
        (_done(1, "", _KILLED_STDERR), (5, 5), "engine_killed: Killed"),
        # A kill beside the JVM's own heap line: the heap line is the cause, whatever the count says.
        (_done(1, "", _KILLED_THEN_HEAP), (5, 5), f"engine_out_of_memory: {_HEAP_LINE}"),
        # Both: astgen killed by the kernel, then the frontend's heap. The first line that names memory is kept.
        (_done(1, "", _ASTGEN_STDERR), (0, 1), "engine_out_of_memory: java.lang.OutOfMemoryError"),
        # The kernel's count alone: the output names no memory, the cgroup's oom_kill rose during the call.
        (_done(1, "", _ASTGEN_BEFORE_HEAP), (0, 1), "engine_out_of_memory: memory.events oom_kill rose during the call"),
        # The process itself killed by signal 9 (a shell's 137, Python's -9), with nothing printed: memory when the
        # count cannot be read or rose, a kill from outside when it can be read and did not rise.
        (_done(137), (None, None), "engine_out_of_memory: killed by signal 9 (exit status 137)"),
        (_done(137), (2, 2), "engine_killed: killed by signal 9 (exit status 137)"),
        (_done(-9), (None, None), "engine_out_of_memory: killed by signal 9 (exit status -9)"),
        (_done(-9), (2, 2), "engine_killed: killed by signal 9 (exit status -9)"),
        (_done(-9), (2, 3), "engine_out_of_memory: memory.events oom_kill rose during the call"),
        # No memory evidence: the exit status stays, with the first line that names an exception, its path cut.
        (_done(1, "", _ASTGEN_BEFORE_HEAP), (0, 0), f"engine_exit_1: {_RETRIEVING_TYPES}"),
        (_done(1, "", _ASTGEN_BEFORE_HEAP), (None, None), f"engine_exit_1: {_RETRIEVING_TYPES}"),
        # Nothing printed and nothing killed: the exit status alone, as before.
        (_done(1), (3, 3), "engine_exit_1"),
    ],
    ids=[
        "heap",
        "heap-no-rise",
        "killed",
        "killed-rose",
        "killed-no-rise",
        "killed-then-heap-no-rise",
        "kernel-and-heap",
        "kernel-only",
        "exit-137",
        "exit-137-no-rise",
        "signal-9",
        "signal-9-no-rise",
        "signal-9-rose",
        "no-rise",
        "no-counter",
        "silent",
    ],
)
def test_a_failed_call_reads_its_real_cause(monkeypatch, completed, kills, reason):
    meter = _meter_over(monkeypatch, completed, kills)
    assert meter.runner(["/opt/joern-cli/joern-parse"], timeout=900) is completed
    assert engine_edge._failure_reason(meter) == reason
    assert meter.exit_status == completed.returncode
    expected = "engine out of memory" if reason.startswith("engine_out_of_memory") else "engine did not start"
    assert shared._cause_statement(reason) == expected


@pytest.mark.parametrize(
    ("kills", "code"), [((None, None), "engine_out_of_memory"), ((7, 8), "engine_out_of_memory"), ((7, 7), "engine_killed")]
)
def test_a_launchers_report_of_a_worker_killed_by_signal_9_is_memory_unless_the_count_says_otherwise(monkeypatch, kills, code):
    # `joern --script` reports its worker JVM's exit as "exit code was N" (the real line above has 1); a worker killed
    # by SIGKILL exits 137, which is that line with 137. A count that can be read and did not rise says the kill came
    # from outside the cgroup's OOM killer: the launcher's exit status stays, and the reason names the kill.
    killed = _SCRIPT_RUNNER_EXIT_1.replace("exit code was 1", "exit code was 137")
    meter = _meter_over(monkeypatch, _done(1, killed, _BANNER + "\n"), kills)
    meter.runner(["/opt/joern-cli/joern", "--script", "overlay.sc"], timeout=900)
    assert engine_edge._failure_reason(meter) == f"{code}: {killed}"
    assert meter.exit_status == 1


def test_the_jvm_options_banner_is_never_the_cause(monkeypatch):
    # The banner echoes the operator's JAVA_TOOL_OPTIONS, which may name OutOfMemoryError in a JVM flag of its own.
    banner = _BANNER + " -XX:+HeapDumpOnOutOfMemoryError"
    meter = _meter_over(monkeypatch, _done(1, "", f"{banner}\n{_ASSERTION}\n"))
    meter.runner(["/opt/joern-cli/joern"], timeout=900)
    assert engine_edge._failure_reason(meter) == f"engine_exit_1: {_ASSERTION}"


# Lines that only mention the error, before the real exception: a frontend's warning echoing source text, and its
# warning about a file named after the error. Their forms are the real WARN lines above, their contents a source file's.
_ECHOED_SOURCE = (
    "2026-12-07 15:08:54.381 WARN  RecoverForPythonFile      Unhandled field structure (BLOCK,tmp0 = raise "
    "OutOfMemoryError('x')) @ app/mem.py#L3"
)
_NAMED_FILE = "2026-12-07 20:14:35.701 WARN  AstCreationPass           Failed to process 'src/errors/OutOfMemoryError.ts'"


@pytest.mark.parametrize(
    ("look_alike", "cause"),
    [(_ECHOED_SOURCE, _ASSERTION), (_NAMED_FILE, _ASSERTION), (_ECHOED_SOURCE, _RETRIEVING_TYPES), (_NAMED_FILE, _RETRIEVING_TYPES)],
    ids=["echoed-source", "file-named-after-the-error", "echoed-source-astgen", "file-named-astgen"],
)
def test_a_line_that_only_mentions_the_error_is_not_memory(monkeypatch, look_alike, cause):
    stderr = f"{_BANNER}\n{look_alike}\n{cause.replace('(path)', '/scratch/export/src/a.ts')}\n"
    meter = _meter_over(monkeypatch, _done(1, "", stderr))
    meter.runner(["/opt/joern-cli/jssrc2cpg"], timeout=900)
    reason = engine_edge._failure_reason(meter)
    assert reason == f"engine_exit_1: {cause}"
    assert shared._cause_statement(reason) == "engine did not start"


def test_a_call_that_exited_0_while_the_oom_killer_struck_is_not_an_answer(monkeypatch):
    # jssrc2cpg went on after astgen was killed: a graph from such a call can miss every file astgen never wrote.
    meter = _meter_over(monkeypatch, _done(0, "", _ASTGEN_BEFORE_HEAP), kills=(0, 1))
    with pytest.raises(subprocess.SubprocessError):
        meter.runner(["/opt/joern-cli/jssrc2cpg"], timeout=900)
    assert meter.outcomes == ["out_of_memory"]
    assert meter.exit_status == 0
    assert engine_edge._failure_reason(meter) == "engine_out_of_memory: memory.events oom_kill rose during the call"


def test_a_call_that_exited_0_is_ok_whatever_it_printed(monkeypatch):
    # Only a failed call is read for memory: an exit 0 with no OOM kill is an answer.
    meter = _meter_over(monkeypatch, _done(0, "", _HEAP_STDERR), kills=(2, 2))
    meter.runner(["/opt/joern-cli/joern-parse"], timeout=900)
    assert meter.outcomes == ["ok"]


def test_the_cause_line_names_no_scratch_path_and_is_bounded(monkeypatch):
    reasons = []
    for stderr in (_OVERLAY_OOM_STDERR, _OTHER_OVERLAY_OOM_STDERR):
        meter = _meter_over(monkeypatch, _done(1, _OVERLAY_STDOUT, stderr))
        meter.runner(["/opt/joern-cli/joern", "--script", "overlay.sc"], timeout=900)
        reasons.append(engine_edge._failure_reason(meter))
    assert reasons == ["engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space"] * 2
    for export in ("/scratch/export", "/scratch/ousast-export-9drz82x3", "/home/mc/.cache/ousast-tmp/ousast-export-q8frb3m2"):
        meter = _meter_over(monkeypatch, _done(1, "", _ASTGEN_BEFORE_HEAP.replace("/scratch/export", export)))
        meter.runner(["/opt/joern-cli/jssrc2cpg"], timeout=900)
        assert engine_edge._failure_reason(meter) == f"engine_exit_1: {_RETRIEVING_TYPES}"
    # A message far longer than a record line (the real line with its message repeated) is cut to a bounded length.
    long_line = "java.lang.RuntimeException: " + "Retrieving types : undefined is not an object (evaluating 'r.flags') " * 20
    meter = _meter_over(monkeypatch, _done(1, "", long_line + "\n"))
    meter.runner(["/opt/joern-cli/jssrc2cpg"], timeout=900)
    reason = engine_edge._failure_reason(meter)
    assert reason.startswith("engine_exit_1: java.lang.RuntimeException: Retrieving types") and len(reason) <= 240, reason


def test_a_timed_out_call_records_no_exit_status(monkeypatch):
    calls = iter([_done(1, "", _KILLED_STDERR), subprocess.TimeoutExpired(cmd="joern", timeout=300)])

    def call(command, **kwargs):
        outcome = next(calls)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(engine_edge, "_engine_call", call)
    meter = engine_edge._EngineMeter()
    meter.runner(["/opt/joern-cli/joern-parse"], timeout=900)
    assert meter.exit_status == 1
    with pytest.raises(subprocess.TimeoutExpired):
        meter.runner(["/opt/joern-cli/joern", "--script", "census.sc"], timeout=300)
    # The census was killed at the ceiling: no exit status of its own, and never the earlier call's.
    assert meter.exit_status is None
    assert engine_edge._failure_reason(meter) == "engine_timeout"


# ---- the cgroup's OOM-kill counter: read where it exists, never a failure where it does not ----


def test_the_oom_kill_counter_is_read_from_this_process_cgroup(tmp_path, monkeypatch):
    monkeypatch.undo()  # the real reader, not the autouse stand-in
    proc = tmp_path / "proc-self-cgroup"
    root = tmp_path / "sys-fs-cgroup"
    monkeypatch.setattr(engine_edge, "_PROC_CGROUP", proc)
    monkeypatch.setattr(engine_edge, "_CGROUP_ROOT", root)
    # The shape the replays read inside the container (`--memory 4g`): the cgroup namespace's root.
    events = "low 0\nhigh 0\nmax 1905\noom 0\noom_kill 1\noom_group_kill 0\nsock_throttled 0\n"
    proc.write_text("0::/\n")
    root.mkdir()
    (root / "memory.events").write_text(events)
    assert engine_edge._oom_kills() == 1
    # On a host: the process's own cgroup under the hierarchy.
    proc.write_text("0::/user.slice/user-1000.slice/session.scope\n")
    scope = root / "user.slice" / "user-1000.slice" / "session.scope"
    scope.mkdir(parents=True)
    (scope / "memory.events").write_text(events.replace("oom_kill 1", "oom_kill 4"))
    assert engine_edge._oom_kills() == 4


@pytest.mark.parametrize(
    ("cgroup", "events"),
    [
        (None, None),  # no /proc/self/cgroup
        ("0::/\n", None),  # no memory.events: the memory controller is not enabled there
        ("12:memory:/docker/abc\n", "oom_kill 1\n"),  # cgroup v1: no unified hierarchy line
        ("0::/\n", "oom 0\n"),  # no oom_kill entry
        ("0::/\n", "oom_kill many\n"),  # not a count
    ],
    ids=["no-proc", "no-events", "cgroup-v1", "no-entry", "not-a-count"],
)
def test_an_unreadable_oom_kill_counter_is_none_and_never_a_failure(tmp_path, monkeypatch, cgroup, events):
    monkeypatch.undo()
    proc = tmp_path / "proc-self-cgroup"
    root = tmp_path / "sys-fs-cgroup"
    root.mkdir()
    monkeypatch.setattr(engine_edge, "_PROC_CGROUP", proc)
    monkeypatch.setattr(engine_edge, "_CGROUP_ROOT", root)
    if cgroup is not None:
        proc.write_text(cgroup)
    if events is not None:
        (root / "memory.events").write_text(events)
    assert engine_edge._oom_kills() is None
    monkeypatch.setattr(engine_edge, "_engine_call", lambda command, **kwargs: _done(0, "ok"))
    meter = engine_edge._EngineMeter()
    assert meter.runner(["/opt/joern-cli/joern-parse"], timeout=900).returncode == 0
    assert meter.outcomes == ["ok"]


# ---- the producer: rows read the real cause ----


class _Staged(_ScriptedEngine):
    """A scripted engine whose named programs and scripts answer as staged: an `(exit status, stdout, stderr)` triple, or
    "timeout"; every other invocation answers as `_ScriptedEngine` does. Keeps the name of every invocation."""

    def __init__(self, staged, **kwargs):
        super().__init__(**kwargs)
        self.staged = dict(staged)
        self.called = []

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        name = next((part for part in parts if part.endswith(".sc")), parts[0]).rsplit("/", 1)[-1]
        self.called.append(name)
        staged = self.staged.get(name)
        if staged is None:
            return super().__call__(command, **kwargs)
        if staged == "timeout":
            raise subprocess.TimeoutExpired(cmd=parts[0], timeout=1)
        status, stdout, stderr = staged
        return subprocess.CompletedProcess(args=command, returncode=status, stdout=stdout, stderr=stderr)


def _frontends_on_path(tmp_path, monkeypatch, names):
    """Stand-ins for `names` alone on PATH, before the system's own programs; the scripted engine answers in their place.

    So the backend's retries are the same on a host without Joern and in the image that has it: a frontend not named
    here is absent, and a failed joern-parse is not retried through it.
    """
    stubs = tmp_path.parent / f"{tmp_path.name}-frontends"
    stubs.mkdir()
    for name in names:
        (stubs / name).write_text("#!/bin/sh\nexit 99\n")
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", os.pathsep.join([str(stubs), "/usr/bin", "/bin"]))


def _two_rows(tmp_path, monkeypatch, engine):
    """The rows of `download` (line 1) and `remove` (line 6) of one Python change, over one Context: one session."""
    root, change = repository(tmp_path, TWO_HANDLERS, lines=[[1, 3], [6, 8]], name="app.py")
    _frontends_on_path(tmp_path, monkeypatch, ("joern", "joern-parse", "pysrc2cpg"))
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    first = JOERN.compute(root, change, "app.py", 1, ctx)
    called = list(engine.called)
    second = JOERN.compute(root, change, "app.py", 6, ctx)
    # Every row of that build language reads the build's cause without starting another process.
    assert engine.called == called, "a row after the failed build started an engine process"
    return first, second


def _assert_failed(row, reason, statement, exit_status):
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == reason
    assert row["feature.joern.flows"] == statement
    assert row["feature.joern.dominance"] == statement
    assert row["provenance.joern.exit_status"] == exit_status
    assert row["provenance.joern.bytes_read"] == 0


def test_a_build_out_of_heap_reads_engine_out_of_memory(tmp_path, monkeypatch):
    engine = _Staged({"joern-parse": (1, _JOERN_PARSE_STDOUT, _HEAP_STDERR)})
    _frontends_on_path(tmp_path, monkeypatch, ("joern", "joern-parse"))
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert engine.called == ["joern-parse"]
    _assert_failed(row, f"engine_out_of_memory: {_HEAP_LINE}", "engine out of memory", 1)
    assert "engine out of memory" in JOERN_CAUSES


def test_a_frontend_killed_by_the_oom_killer_reads_engine_out_of_memory(tmp_path, monkeypatch):
    engine = _Staged({"joern-parse": (1, "", _KILLED_STDERR)})
    _frontends_on_path(tmp_path, monkeypatch, ("joern", "joern-parse"))
    row = _joern_row(tmp_path, monkeypatch, engine)
    _assert_failed(row, "engine_out_of_memory: Killed", "engine out of memory", 1)


def test_a_failed_overlay_step_ends_the_session_with_its_cause(tmp_path, monkeypatch):
    # vibe-trading 9e4b, replayed: joern-parse out of heap, the direct pysrc2cpg build fine, the overlay step out of
    # heap. Before: the backend kept the raw graph and the census redid the overlays until the 300 s ceiling.
    engine = _Staged({"joern-parse": (1, _JOERN_PARSE_STDOUT, _HEAP_STDERR), "overlay.sc": (1, _OVERLAY_STDOUT, _OVERLAY_OOM_STDERR)})
    first, second = _two_rows(tmp_path, monkeypatch, engine)
    assert engine.called == ["joern-parse", "pysrc2cpg", "overlay.sc"], "no census, no question after the failed overlay step"
    for row in (first, second):
        _assert_failed(row, "engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space", "engine out of memory", 1)


def test_an_overlay_step_failed_for_another_cause_ends_the_session_and_keeps_its_line(tmp_path, monkeypatch):
    engine = _Staged({"joern-parse": (1, "", ""), "overlay.sc": (1, _SCRIPT_RUNNER_EXIT_1 + "\n", _OVERLAY_ASSERTION_STDERR)})
    first, second = _two_rows(tmp_path, monkeypatch, engine)
    assert engine.called == ["joern-parse", "pysrc2cpg", "overlay.sc"]
    for row in (first, second):
        _assert_failed(row, f"{_REFUSED} ({_ASSERTION})", "engine did not start", 1)


def test_an_overlay_step_that_timed_out_ends_the_session_with_no_exit_status(tmp_path, monkeypatch):
    engine = _Staged({"joern-parse": (1, "", _KILLED_STDERR), "overlay.sc": "timeout"})
    first, second = _two_rows(tmp_path, monkeypatch, engine)
    assert engine.called == ["joern-parse", "pysrc2cpg", "overlay.sc"]
    for row in (first, second):
        # The overlay step was killed at its ceiling: not joern-parse's exit 1 beside the timeout.
        _assert_failed(row, "engine_timeout", "engine timed out", None)


# The overlay step as Joern answers it, exit 0 with its payload, having saved no graph (`_apply_overlays`).
_OVERLAY_SAVED_NOTHING = (0, f"{BEGIN}\n{{}}\n{END}\n", "")


@pytest.mark.parametrize(
    ("staged", "programs", "reason", "exit_status"),
    [
        # joern-parse timed out or ran out of heap, the direct pysrc2cpg build worked, and the overlay step exited 0 with
        # no saved graph: the overlay step ended the build. Before: "engine timed out", or joern-parse's heap line, with
        # the overlay step's exit status 0 beside it.
        ({"joern-parse": "timeout", "overlay.sc": _OVERLAY_SAVED_NOTHING}, ["joern-parse", "pysrc2cpg", "overlay.sc"], _REFUSED, 0),
        (
            {"joern-parse": (1, _JOERN_PARSE_STDOUT, _HEAP_STDERR), "overlay.sc": _OVERLAY_SAVED_NOTHING},
            ["joern-parse", "pysrc2cpg", "overlay.sc"],
            _REFUSED,
            0,
        ),
        # joern-parse timed out or ran out of heap, then pysrc2cpg exited 0 and wrote no graph: pysrc2cpg ended the build,
        # and the backend named no refusal.
        ({"joern-parse": "timeout", "pysrc2cpg": (0, "", "")}, ["joern-parse", "pysrc2cpg"], "engine_failure", 0),
        ({"joern-parse": (1, "", _HEAP_STDERR), "pysrc2cpg": (0, "", "")}, ["joern-parse", "pysrc2cpg"], "engine_failure", 0),
    ],
    ids=["timeout-then-no-saved-graph", "heap-then-no-saved-graph", "timeout-then-no-graph", "heap-then-no-graph"],
)
def test_a_call_the_backend_recovered_from_never_names_the_row(tmp_path, monkeypatch, staged, programs, reason, exit_status):
    """The reviewer's probes of round 2: the reason came from the last FAILED call, the exit status from the last call."""
    engine = _Staged(staged)
    first, second = _two_rows(tmp_path, monkeypatch, engine)
    assert engine.called == programs
    for row in (first, second):
        _assert_failed(row, reason, "engine did not start", exit_status)


def test_a_typescript_build_whose_astgen_was_killed_reads_engine_out_of_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_edge, "_oom_kills", iter([0, 1]).__next__)
    rows = _ask(
        tmp_path,
        monkeypatch,
        {"src/main.ts": 'export function main(req: any, res: any): void {\n  res.send("x");\n}\n'},
        [("src/main.ts", 1)],
        taint=[],
        dominance=[],
        engine_type=lambda **kwargs: _Staged({"jssrc2cpg": (1, "", _ASTGEN_STDERR)}, **kwargs),
    )
    _assert_failed(rows[0], "engine_out_of_memory: java.lang.OutOfMemoryError", "engine out of memory", 1)


def test_a_timed_out_question_records_no_exit_status(tmp_path, monkeypatch):
    # The build, the census and the dominance question exited 0; the taint question was killed at its ceiling.
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, _SequencedEngine(taint=[_FLOW], taint_answers=["timeout"]))
    assert row["provenance.joern.reason"] == "engine_timeout"
    assert row["provenance.joern.exit_status"] is None
    assert row["provenance.joern.questions_started"] == 2
    assert row["provenance.joern.questions_answered"] == 1


def test_a_question_out_of_heap_reads_engine_out_of_memory(tmp_path, monkeypatch):
    engine = _Staged({"dominance.sc": (1, _SCRIPT_RUNNER_EXIT_1 + "\n", _QUESTION_HEAP)})
    _stub_frontends(tmp_path, monkeypatch)
    row = _joern_row(tmp_path, monkeypatch, engine)
    assert row["provenance.joern.reason"] == "engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space"
    assert row["feature.joern.flows"] == "engine out of memory"
    assert row["provenance.joern.exit_status"] == 1
    assert row["provenance.joern.bytes_read"] > 0, "the graph was built and read; the question ran out of memory"
    assert row["provenance.joern.questions_started"] == 1
    assert row["provenance.joern.questions_answered"] == 0


# The openniw ordinary change 35c0e29e, `webpage/app/page.tsx`: JSX text holding `&&` is valid TSX that the site builds
# with, and the tree-sitter TSX grammar rejects it (diagnosis, question 3: `<pre ...>mkdir my-niw && cd my-niw`).
_TSX_PAGE = 'export default function Page() {\n  return <pre className="install">mkdir my-niw && cd my-niw</pre>;\n}\n'


def test_a_source_the_parser_rejects_says_the_source_could_not_be_read(tmp_path, monkeypatch):
    (row,) = _ask(tmp_path, monkeypatch, {"webpage/app/page.tsx": _TSX_PAGE}, [("webpage/app/page.tsx", 2)], taint=[], dominance=[])
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "source_parse_failed: webpage/app/page.tsx: source parse failed"
    assert row["feature.joern.flows"] == "source could not be read"
    assert row["feature.joern.dominance"] == "source could not be read"
    # As in E0: the change's session itself was healthy.
    assert row["provenance.joern.exit_status"] == 0 and row["provenance.joern.bytes_read"] > 0


# ---- no failure is stored ----


_BUILD = ("joern", "joern-parse")
_RETRIED = ("joern", "joern-parse", "pysrc2cpg")
_STORED_NOTHING = [
    (_BUILD, {"joern-parse": (1, _JOERN_PARSE_STDOUT, _HEAP_STDERR)}, f"engine_out_of_memory: {_HEAP_LINE}"),
    (_BUILD, {"joern-parse": (1, "", _KILLED_STDERR)}, "engine_out_of_memory: Killed"),
    (_BUILD, {"dominance.sc": (1, "", _QUESTION_HEAP)}, "engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space"),
    (
        _RETRIED,
        {"joern-parse": (1, _JOERN_PARSE_STDOUT, _HEAP_STDERR), "overlay.sc": (1, _OVERLAY_STDOUT, _OVERLAY_OOM_STDERR)},
        "engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space",
    ),
    (_RETRIED, {"joern-parse": (1, "", ""), "overlay.sc": (1, "", _OVERLAY_ASSERTION_STDERR)}, f"{_REFUSED} ({_ASSERTION})"),
    (_BUILD, {"joern-parse": (1, "", "")}, "engine_exit_1"),
    (_BUILD, {"joern-parse": "timeout"}, "engine_timeout"),
    (_BUILD, {"taint.sc": "timeout"}, "engine_timeout"),
]


@pytest.mark.parametrize(
    ("frontends", "staged", "reason"),
    _STORED_NOTHING,
    ids=["heap", "killed", "question-heap", "overlay-heap", "overlay-other", "exit-1", "build-timeout", "question-timeout"],
)
def test_no_engine_failure_is_stored(tmp_path, monkeypatch, frontends, staged, reason):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path)
    _frontends_on_path(tmp_path, monkeypatch, frontends)
    store = FileStore(tmp_path / "store")
    for _ in range(2):
        engine = _Staged(staged, taint=[_FLOW])
        monkeypatch.setattr(engine_edge, "_engine_call", engine)
        monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
        row = module.joern_producer(store).compute(root, change, "app.py", 4, Context(root, change))
        assert engine.called, "a failure is computed again on every run, never read back"
        assert row["provenance.joern.ok"] is False, row
        assert row["provenance.joern.reason"] == reason
        assert row["provenance.joern.cache"] == "not_stored"
        assert row["provenance.joern.cache_key"]
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


# ---- a PHP build in shards: a failed overlay step on any shard ends the session ----
#
# php2cpg drops a file from the whole-tree build (the warning's real form, `cpg/backend.py`, `_unparsed_files`); the
# census says the graph lacks it; the backend builds the rest of the tree without it (the remainder) and the dropped file
# alone (the island), each with its own overlay step. The overlay steps answer in order: the whole tree, the remainder,
# the island.

_A_PHP = "<?php\nfunction a($request) {\n  return file_get_contents($_GET['f']);\n}\n"
_B_PHP = "<?php\nfunction b($x) {\n  return $x;\n}\n"
_PHP_CENSUS = {"files": "1", "methods": "1", "file_names": ["a.php"], "overlays": "dataflowOss", "maxHeapMB": "2048"}
_NO_SAVED_GRAPH = "exit 0, no saved graph"


class _PhpShards(_Staged):
    """A scripted engine over a two-file PHP tree whose whole-tree php2cpg build drops `b.php`, and whose overlay steps
    answer by their order: a staged triple, `_NO_SAVED_GRAPH` (exit 0 with the payload, no graph saved), or as Joern
    answers when not named."""

    def __init__(self, overlays, **kwargs):
        super().__init__({}, census=_PHP_CENSUS, methods=("a", "b"), **kwargs)
        self.overlays = dict(overlays)
        self.overlay_steps = 0

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if any(part.endswith("overlay.sc") for part in parts):
            self.overlay_steps += 1
            staged = self.overlays.get(self.overlay_steps)
            if staged == _NO_SAVED_GRAPH:
                self.called.append("overlay.sc")
                return self._fenced(command, {})
            if staged is not None:
                self.called.append("overlay.sc")
                status, stdout, stderr = staged
                return subprocess.CompletedProcess(args=command, returncode=status, stdout=stdout, stderr=stderr)
        completed = super().__call__(command, **kwargs)
        whole_tree = parts[0].endswith("php2cpg") and "--exclude" not in parts and not any("excluded-root" in p for p in parts)
        if whole_tree:
            return subprocess.CompletedProcess(command, 0, "WARN AstCreationPass Failed to process 'b.php'\n", "")
        return completed


# The programs of a sharded build, in order: the whole tree (dropping b.php, retried to the last attempt), its overlay
# step; the remainder and its overlay step; the island and its overlay step. The overlay payload is the census.
_WHOLE_TREE = ["php2cpg"] * 4 + ["overlay.sc"]
_REMAINDER = [*_WHOLE_TREE, "php2cpg", "overlay.sc"]
_ISLAND = [*_REMAINDER, "php2cpg", "overlay.sc"]
_OOM = "engine_out_of_memory: java.lang.OutOfMemoryError: Java heap space"


@pytest.mark.parametrize(
    ("overlays", "programs", "reason", "statement", "exit_status"),
    [
        ({2: (1, _OVERLAY_STDOUT, _OVERLAY_OOM_STDERR)}, _REMAINDER, _OOM, "engine out of memory", 1),
        (
            {3: (1, _SCRIPT_RUNNER_EXIT_1 + "\n", _OVERLAY_ASSERTION_STDERR)},
            _ISLAND,
            f"{_REFUSED} ({_ASSERTION})",
            "engine did not start",
            1,
        ),
        ({3: (1, _OVERLAY_STDOUT, _OVERLAY_OOM_STDERR)}, _ISLAND, _OOM, "engine out of memory", 1),
        ({2: _NO_SAVED_GRAPH}, _REMAINDER, _REFUSED, "engine did not start", 0),
        ({3: _NO_SAVED_GRAPH}, _ISLAND, _REFUSED, "engine did not start", 0),
    ],
    ids=["remainder-heap", "island-assertion", "island-heap", "remainder-no-saved-graph", "island-no-saved-graph"],
)
def test_a_failed_overlay_step_on_a_php_shard_ends_the_session(tmp_path, monkeypatch, overlays, programs, reason, statement, exit_status):
    """Before: the shard was dropped and the build went on, its rows read "function not found in graph", and the row of an
    overlay step that exited 0 without a saved graph was stored (design.md, Amendment 18)."""
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=_A_PHP, name="a.php", extra={"b.php": _B_PHP})
    _frontends_on_path(tmp_path, monkeypatch, ("joern", "joern-parse", "php2cpg"))
    store = FileStore(tmp_path / "store")
    for _ in range(2):
        engine = _PhpShards(overlays)
        monkeypatch.setattr(engine_edge, "_engine_call", engine)
        monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
        ctx = Context(root, change)
        producer = module.joern_producer(store)
        rows = [producer.compute(root, change, "a.php", 2, ctx)]
        assert engine.called == programs, "no process after the failed overlay step"
        rows.append(producer.compute(root, change, "b.php", 2, ctx))
        assert engine.called == programs, "a row after the failed build started an engine process"
        for row in rows:
            _assert_failed(row, reason, statement, exit_status)
            assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


# ---- every sequence of a build's call outcomes is read from one call ----
#
# Design.md, Amendment 18, review round 2: the reason, the statement, the kept line and the exit status of a failed build
# or question come from ONE call, the decisive call. A build's is its last invocation, the one after which the backend
# gave up; a call that failed before it was one the backend recovered from (joern-parse timed out, the direct frontend
# build worked) and names nothing. A question's is its own call. The test runs, on each build path, every sequence of call
# outcomes the backend can produce, each call answering as the engine does or failing in each way of `_FAILURES`, and
# reads each failed row against its decisive call alone: the last call its work started.
#
# Each program fails with a line of its own, so a reason carrying another call's line shows: the real forms of the first
# E0 run (an uncaught exception, the JVM's heap line, the shell's "Killed") with the program named as the thread (a
# variant: the real lines name "main").

_FAILURES = ("exit_1", "out_of_memory", "timeout", "no_graph", "out_of_memory_exit_0", "killed")
_HEAP = "java.lang.OutOfMemoryError: Java heap space"


def _thread_line(program, cause):
    return f'Exception in thread "{program}" {cause}'


def _failed_call(command, program, outcome, kills, inner):
    """`program`'s call failing as `outcome`. `kills` is the cgroup's OOM-kill count, which only an exit 0 under the OOM
    killer raises: every other failure leaves it as it was, so a "Killed" here is a kill from outside."""
    if outcome == "timeout":
        raise subprocess.TimeoutExpired(cmd=str(command[0]), timeout=1)
    if outcome == "no_graph":
        # Exit 0 and nothing to use: a frontend that wrote no graph, an overlay step that saved none, a script that
        # printed no answer.
        return inner._fenced(command, {}) if program == "overlay.sc" else subprocess.CompletedProcess(command, 0, "", "")
    if outcome == "out_of_memory_exit_0":
        # jssrc2cpg going on after the kernel killed astgen (replay 1): exit 0 while the count rose.
        kills[0] += 1
        return subprocess.CompletedProcess(command, 0, "", _ASTGEN_BEFORE_HEAP)
    stderr = {
        "exit_1": f"{_BANNER}\n{_thread_line(program, _ASSERTION)}\n",
        "out_of_memory": f"{_BANNER}\n{_thread_line(program, _HEAP)}\n",
        "killed": _KILLED_STDERR,
    }[outcome]
    return subprocess.CompletedProcess(command, 1, "", stderr)


class _Planned:
    """An engine whose n-th call fails as `plan[n]`, and answers as `inner` does past the plan or where it says "ok"."""

    def __init__(self, inner, plan, kills):
        self.inner, self.plan, self.kills = inner, plan, kills
        self.called = []

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        program = next((part for part in parts if part.endswith(".sc")), parts[0]).rsplit("/", 1)[-1]
        index = len(self.called)
        self.called.append(program)
        outcome = self.plan[index] if index < len(self.plan) else "ok"
        if outcome == "ok":
            return self.inner(command, **kwargs)
        return _failed_call(command, program, outcome, self.kills, self.inner)


def _decided_by(program, outcome):
    """The reason and exit status of a row whose decisive call was `program`'s, answering `outcome`."""
    if outcome == "timeout":
        return "engine_timeout", None
    if outcome == "out_of_memory":
        return f"engine_out_of_memory: {_thread_line(program, _HEAP)}", 1
    if outcome == "out_of_memory_exit_0":
        return "engine_out_of_memory: memory.events oom_kill rose during the call", 0
    if outcome == "killed":
        return "engine_killed: Killed", 1
    refused = _REFUSED if program == "overlay.sc" and outcome != "ok" else ""
    if outcome == "exit_1":
        line = _thread_line(program, _ASSERTION)
        return (f"{refused} ({line})" if refused else f"engine_exit_1: {line}"), 1
    # The call exited 0 ("ok" or "no_graph") and the backend could not use what it made.
    return refused or "engine_failure", 0


def _misread(plan, called, row, stored):
    """What a row says that its decisive call does not; "" when nothing."""
    if row["provenance.joern.ok"]:
        return "" if row["provenance.joern.exit_status"] == 0 else f"an answered row with exit status {row['provenance.joern.exit_status']}"
    read = (row["provenance.joern.reason"], row["provenance.joern.exit_status"], row["feature.joern.flows"], row["feature.joern.dominance"])
    if str(read[0]).startswith("engine_recovered: "):
        failed = next(outcome for outcome in plan if outcome != "ok")
        recorded = "out_of_memory" if failed == "out_of_memory_exit_0" else failed
        expected = (f"engine_recovered: startup invocation {recorded} was recovered", 0, "engine work degraded", "engine work degraded")
        problems = [] if read == expected else [f"read {read}; the recovered startup says {expected}"]
        if stored or row["provenance.joern.cache"] != "not_stored":
            problems.append(f"a failure stored ({row['provenance.joern.cache']}, {stored})")
        return "; ".join(problems)
    if str(read[0]).startswith("graph_incomplete: "):
        incomplete = {
            "graph_incomplete: frontend dropped 1 source file",
            "graph_incomplete: graph has 2 shards",
        }
        reason = str(read[0]) if read[0] in incomplete else "graph_incomplete: unexpected cause"
        expected = (reason, 0, "engine work degraded", "engine work degraded")
        problems = [] if read == expected else [f"read {read}; the incomplete graph says {expected}"]
        if stored or row["provenance.joern.cache"] != "not_stored":
            problems.append(f"a failure stored ({row['provenance.joern.cache']}, {stored})")
        return "; ".join(problems)
    decisive = len(called) - 1
    program, outcome = called[decisive], plan[decisive] if decisive < len(plan) else "ok"
    reason, exit_status = _decided_by(program, outcome)
    statement = shared._cause_statement(reason)
    problems = []
    if read != (reason, exit_status, statement, statement):
        problems.append(f"read {read}; the decisive call {program}={outcome} says {(reason, exit_status, statement)}")
    if read[0] == "engine_timeout" and read[1] is not None:
        problems.append("a timeout row with an exit status")
    if str(read[0]).startswith("engine_out_of_memory") and read[1] == 0 and outcome != "out_of_memory_exit_0":
        problems.append("an out-of-memory row with exit status 0 whose decisive call shows no memory")
    if stored or row["provenance.joern.cache"] != "not_stored":
        problems.append(f"a failure stored ({row['provenance.joern.cache']}, {stored})")
    return "; ".join(problems)


def _every_sequence(run, failing):
    """Every sequence of call outcomes the backend can produce: the run in which no call fails, then, for each call of a
    run that answered as the engine does and is one the path fails (`failing(called)`), each failure in its place, the
    calls before it answering as they did in that run."""
    runs, plans = [], [()]
    while plans:
        plan = plans.pop()
        called, row, stored = run(plan)
        runs.append((plan, called, row, stored))
        for position in failing(called):
            if position >= len(plan):
                plans.extend((*plan, *("ok",) * (position - len(plan)), failure) for failure in _FAILURES)
    return runs


def _every_call(called):
    return range(len(called))


def _shard_steps(called):
    """The calls the php-shards path fails: the whole tree's overlay step, the remainder and the island, each with its own
    overlay step. The four whole-tree attempts, each dropping b.php, and the backend's census that finds the drop answer
    as the engine does: they are what makes the build sharded. Where the build leaves the path, the rest answers as the
    engine does too: joern-parse (the "python" path) and the census and questions of a graph of one shard (both paths)."""
    censuses = [position for position, program in enumerate(called) if program == "census.sc"]
    stops = [position for position, program in enumerate(called) if program == "joern-parse"] + censuses[1:]
    return [position for position in range(4, min(stops, default=len(called))) if position not in censuses[:1]]


class _AnsweringShards(_PhpShards):
    """`_PhpShards` whose questions answer about `a.php`, so a graph of one shard answers the row."""

    def __call__(self, command, **kwargs):
        script = next((str(part) for part in command if str(part).endswith(".sc")), "").rsplit("/", 1)[-1]
        if script == "dominance.sc":
            return self._fenced(command, _dominance_context(["a"], path="a.php"))
        if script == "taint.sc":
            return self._fenced(command, _taint_answer())
        return super().__call__(command, **kwargs)


class _MissingRemainderGraph(_AnsweringShards):
    """The remainder frontend exits zero but writes nothing; the island and every question answer normally."""

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if parts[0].endswith("php2cpg") and "--exclude" in parts:
            self.called.append("php2cpg")
            return subprocess.CompletedProcess(command, 0, "", "")
        return super().__call__(command, **kwargs)


class _CleanAnsweringShards(_AnsweringShards):
    """Two clean shards whose overlay payloads name the remainder and island files separately."""

    def __init__(self):
        super().__init__({})
        self.censuses = iter(
            [
                _PHP_CENSUS,
                _PHP_CENSUS,
                {**_PHP_CENSUS, "file_names": ["b.php"]},
            ]
        )

    def __call__(self, command, **kwargs):
        script = next((str(part) for part in command if str(part).endswith(".sc")), "").rsplit("/", 1)[-1]
        if script == "overlay.sc":
            self.census = next(self.censuses)
        return super().__call__(command, **kwargs)


def test_a_clean_multi_shard_php_graph_is_incomplete_with_combined_source_evidence(tmp_path, monkeypatch):
    """Before task 4.9, ``run('census')`` returned None for two shards and this row read generic engine_failure."""
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=_A_PHP, name="a.php", extra={"b.php": _B_PHP})
    _frontends_on_path(tmp_path, monkeypatch, ("joern", "joern-parse", "php2cpg"))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    store = FileStore(tmp_path / "store")
    engine = _CleanAnsweringShards()
    monkeypatch.setattr(engine_edge, "_engine_call", engine)

    row = module.joern_producer(store).compute(root, change, "b.php", 2, Context(root, change))

    assert engine.called == _ISLAND, "each overlay carries its shard census and no row query runs"
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "graph_incomplete: graph has 2 shards"
    assert row["feature.joern.flows"] == "engine work degraded"
    assert row["feature.joern.dominance"] == "engine work degraded"
    assert row["provenance.joern.bytes_read"] == len(_A_PHP.encode()) + len(_B_PHP.encode())
    assert row["provenance.joern.exit_status"] == 0
    assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


def test_a_php_row_over_a_missing_remainder_graph_stays_failed_and_not_stored(tmp_path, monkeypatch):
    """The backend refuses the incomplete session, which cannot become a stored answer."""
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=_A_PHP, name="a.php", extra={"b.php": _B_PHP})
    _frontends_on_path(tmp_path, monkeypatch, ("joern", "joern-parse", "php2cpg"))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    store = FileStore(tmp_path / "store")
    engine = _MissingRemainderGraph({})
    monkeypatch.setattr(engine_edge, "_engine_call", engine)

    row = module.joern_producer(store).compute(root, change, "b.php", 2, Context(root, change))

    assert engine.called == [*_WHOLE_TREE, "php2cpg"], "the missing remainder starts no overlay or island build"
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"] == "engine_failure"
    assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


_TS_MAIN = 'export function main(req: any, res: any): void {\n  res.send("x");\n}\n'
_TS_CENSUS = {**_PHP_CENSUS, "file_names": ["main.ts"]}
_PY_CENSUS = {**_PHP_CENSUS, "file_names": ["app.py"]}
# Per build path: the tree and the asked row, the programs on PATH, the engine's own answers, the calls the path fails,
# and how many sequences the backend produces on it.
_BUILD_PATHS = {
    # joern-parse; when it fails, pysrc2cpg and its overlay step; then the census and the row's two questions.
    "python": (
        ({}, PY_APP, "app.py", 4),
        _RETRIED,
        lambda: _Answering(census=_PY_CENSUS, taint=_taint_answer(), dominance=_dominance_context(["download"])),
        _every_call,
        205,
    ),
    # jssrc2cpg and its overlay step, then the census and the questions.
    "typescript": (
        ({}, _TS_MAIN, "main.ts", 1),
        ("joern", "joern-parse", "jssrc2cpg"),
        lambda: _Answering(census=_TS_CENSUS, taint=_taint_answer(), dominance=_dominance_context(["main"], path="main.ts")),
        _every_call,
        31,
    ),
    # php2cpg dropping b.php from the whole tree; its overlay step; the remainder and the island, each with its own.
    "php-shards": (
        ({"b.php": _B_PHP}, _A_PHP, "a.php", 2),
        ("joern", "joern-parse", "php2cpg"),
        lambda: _AnsweringShards({}),
        _shard_steps,
        91,
    ),
}


@pytest.mark.parametrize("path", list(_BUILD_PATHS))
def test_every_sequence_of_a_builds_call_outcomes_is_read_from_one_call(tmp_path, monkeypatch, path):
    (extra, text, asked, line), frontends, engine_type, failing, sequences = _BUILD_PATHS[path]
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=text, name=asked, extra=extra)
    _frontends_on_path(tmp_path, monkeypatch, frontends)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    # The cgroup's OOM-kill count, readable: it rises only during a call planned to exit 0 under the OOM killer.
    kills = [0]
    monkeypatch.setattr(engine_edge, "_oom_kills", lambda: kills[0])
    stores = iter(range(10_000))

    def run(plan):
        engine = _Planned(engine_type(), plan, kills)
        monkeypatch.setattr(engine_edge, "_engine_call", engine)
        store = FileStore(tmp_path / "stores" / str(next(stores)))
        row = module.joern_producer(store).compute(root, change, asked, line, Context(root, change))
        return engine.called, row, store.blob_names(module.JOERN_CACHE_PREFIX)

    runs = _every_sequence(run, failing)
    misread = [f"{called} {plan}: {problem}" for plan, called, row, stored in runs if (problem := _misread(plan, called, row, stored))]
    assert not misread, f"{len(misread)} of {len(runs)} sequences:\n" + "\n".join(misread[:40])
    if path == "php-shards":
        assert all(not row["provenance.joern.ok"] for _, _, row, _ in runs)
        assert any(str(row["provenance.joern.reason"]).startswith("graph_incomplete: ") for _, _, row, _ in runs)
    else:
        assert any(row["provenance.joern.ok"] for _, _, row, _ in runs), "no sequence answered: the table read no healthy run"
    assert len(runs) == sequences, f"{len(runs)} sequences on {path}"


def test_a_source_the_parser_rejects_is_never_stored(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, text=_TSX_PAGE, name="page.tsx")
    _stub_frontends(tmp_path, monkeypatch)
    store = FileStore(tmp_path / "store")
    census = {"files": "1", "methods": "1", "file_names": ["page.tsx"], "overlays": "dataflowOss", "maxHeapMB": "2048"}
    monkeypatch.setattr(engine_edge, "_engine_call", _Staged({}, census=census))
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    row = module.joern_producer(store).compute(root, change, "page.tsx", 2, Context(root, change))
    assert row["provenance.joern.reason"] == "source_parse_failed: page.tsx: source parse failed"
    assert row["feature.joern.flows"] == "source could not be read"
    assert row["provenance.joern.cache"] == "off_no_key"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []


# ---- in the image ----


@pytest.mark.docker
def test_a_heap_too_small_for_the_engine_reads_engine_out_of_memory_in_the_image(tmp_path):
    """The real engine given a heap far below what it needs: the row must name memory, not "engine did not start".

    The heap is a guess at a size the JVM starts with and the frontend cannot finish in; not run when it was written
    (task 4.4 part b ran no container)."""
    from test_hunt_annotations_image import _row_from_image, _shipped_image

    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "plain", env=("OPENULTRASAST_CPG_HEAP_MB=16",))
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"].split(":", 1)[0] == "engine_out_of_memory", row["provenance.joern.reason"]
    assert row["feature.joern.flows"] == "engine out of memory"

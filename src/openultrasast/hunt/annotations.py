"""The prover's trace and Joern's results as driver annotations: ordered text, or one stated cause.

Two producers of the dspy driver stage one (design.md, "Producer `trace`" and "Producer `joern`"):
the `trace` producer runs one `prove_change` per change and renders the changed function's traces as
ordered text; the `joern` producer builds the head revision's graph once per revision through
`JoernBackend` and asks, per changed function, the taint query with the `path` spec of the file's
language and the dominance query with the `access_control` spec. Each hands the driver either the
ordered text or one cause from the closed list of its own.

First check of task 2.1, run on 2026-12-03 with instrumented fixtures: the prover's
`coverage.unchecked_by_reason` is a counter over the whole change and its `degradations` name
files only with exception type names, so the two fields do not attribute a closed-list cause to
a location. A degradation that names the location's file and carries one of the prover's own
reasons ("language_unsupported", "no_facts", "framework_unrecognised") decides "language not
supported" or "no entry recognised"; every other location without a trace is recorded as "to be
read". "operation not recognised" and "call unresolved" have no reason vocabulary anywhere in
the prover's fields and stay unproducible from them; the gap is reported, not papered over with
an invented mapping.

The joern producer's causes, and what each one means:

* "no source-to-sink path" is the RESULT of a taint query that ran. It is only ever recorded over
  a graph whose own census lists the location's file, for a function the graph holds (see below),
  and from a taint answer that is a list closed by the engine's `operation_inventory_complete`
  marker, so a query about an input the engine never opened, or about a function it never
  resolved, cannot read as a clean result.
* "language not supported" is a failure: the file's language has no `path` taint spec and no
  `access_control` dominance spec, so there is no question to ask.
* "function not found in graph" is a failure (design.md, Amendment 3): the engine ran, exited 0
  over a graph of nonzero bytes, and its own account says the graph does not hold the asked
  subject. `provenance.joern.reason` names which account: "dominance_function_unresolved" (no
  method of the asked file is the subject), "dominance_scope_empty" (the graph holds no method of
  the file at all), "source_file_absent_from_graph" (the census does not list the file).
* "source could not be read" is a failure (Amendment 3): the producer could not read the checkout,
  or could not write its commit out for the engine; the reason is "source_unreadable: <what
  failed>" (git or the file system in its own words, or the export's refusal).
* "engine did not start" is the statement for every OTHER engine-side failure to deliver a usable
  run over the input: an engine that is not installed, one that exits nonzero, one whose census
  cannot be read, a graph that holds no file at all (zero source bytes), a build the backend
  refused by name, and an answer that cannot be read as one. The closed list has one statement for
  all of them and `provenance.joern.reason` names which one it was ("engine_did_not_start",
  "engine_did_not_start: no home directory for the engine (<the error>)" (TMPDIR refused the engine's
  HOME; the checkout itself was read), "engine_exit_1", "engine_undecodable" (output that is not
  UTF-8), "no_source_bytes", "engine_build_refused: <the backend's own words>", "taint_answer_not_a_list",
  "taint_inventory_missing", "taint_row_unlocated", "dominance_answer_not_a_list",
  "dominance_context_missing", "dominance_row_unlocated", "engine_failure"). The two
  `_row_unlocated` reasons are a row in the asked file whose own line is missing or -1, so it
  cannot be placed inside or outside the asked span.

The contract: a row counts only if its own file and line lie in the asked span. Both scripts
answer about a superset of the question -- `filename.endsWith(file)` admits a twin file with the
same tail (`packages/x/src/index.ts` for `src/index.ts`, `webapp.py` for `app.py`), a name matches
every method of that name in the file, and an empty name asks about the whole file -- so the
producer never takes an answer as being about its question. The asked subject (`_Asked`) is the
`function` or `anonymous` source span of the function whose decorators hold the location, else the
innermost such span holding it; the name sent to both queries is that span's name for a `function`
and empty for an `anonymous` one (a class method or an arrow in TypeScript). One validator
(`_about`) decides for both columns: the row's file must be the asked file exactly (after `./`
normalisation) and its line must lie in the span. A flow is placed by its sink (`sinkFile`,
`sinkLine`); a dominance row by its carrier call (`viaFile`, `viaLine`) when `dominance.sc` filled
them -- an operation of another module carried here by a call the asked function writes -- and by
the operation (`opFile`, `opLine`) otherwise. The census is matched the same way: a file is in the
graph only under its own path. Engine and source line spans differ at the end (pysrc gave `get` 5-8
for a source span of 5-6), so spans are compared by overlap or containment, never equality.

Decorator lines and module-level lines (design.md, Amendment 4, decided 2026-12-05). A source span
starts at the `def` or at the method's name, never at the decorators written above it, so before
task 2.5 a changed `@login_required` was a module-level location and read "no source-to-sink path"
with an empty dominance answer while its function held both. A changed decorator line now belongs
to the function it decorates: the subject is that function, asked by its name and span exactly as
a line of its body is, so the two share one key; the decorators are part of the subject's content
(`_subject_digest`), and rows are still placed by the function's own lines. The decorators are read
from the same parser as the spans (`_decorated`): Python's `decorated_definition`, the decorators
before a TypeScript method in its class body, and those of a TypeScript class field whose value is
the function. Joern starts a decorated TypeScript method or accessor at its first decorator, not at its
name, so `_resolved` also takes a method of the graph that starts among the subject's decorators and runs
into its lines; a field that holds a function and a Python function start where the source span does
(measured in the image, 2026-12-06). A class decorator decorates no function. Every other line outside every function and
anonymous span keeps the module-level rule: the subject is the file's lines outside every such span,
so a module-level location takes only rows whose line lies there and can never be credited with a
function's flow. A row whose own line is a decorator line is such a row: the decorator call runs in
the module, when the function is defined.

Whether the asked subject is in the graph is read from the dominance answer, which is asked
first and with `contextEvidence=true`: `dominance.sc` then appends a `context_summary` row and one
`context_method` row per method of each file it matched (or a `context_scope_empty` boundary),
after its operation rows, which the flag does not change. A dominance answer without the summary
row is unreadable. The subject is resolved (`_resolved`) only by a `context_method` row with the
asked file's exact path whose lines overlap the span: for a named span its `function` must be the
name, for an anonymous span its `startLine` must lie inside the span, and at module level any
method of the file will do. An operation row's `opMethod` is the script's attribution and resolves
nothing. An unresolved subject fails both columns. The taint flow query cannot say this itself: its
context rows exist only in the evidence-only mode (`taint.sc`, `evidenceS == "true"`), never in the
`trace` flow mode this producer asks, and its single-request form does not even declare the
`contextEvidence` parameter, so the backend drops it. Its own guard is the inventory marker the flow
mode always closes with; an answer without it was cut short.
* "engine timed out" is reserved for a timeout the instrument observed.

The reason names the failure that produced the row: the instrument keeps every invocation's
outcome in order, and a row is failed by the last failed invocation of its own work (the session's
build for a build failure, this row's two questions otherwise), never by an earlier row's. Any
outcome other than "ok" among this row's own invocations fails it, even when the backend still
handed back rows: a graph split into shards answers from the shards that ran, and an answer from
half a graph is not an answer about the subject.

The instrument (Requirement 2.4, 2.5, 2.6): every engine invocation goes through one metered
runner between `JoernBackend` and the process boundary, so the record holds the engine's exit
status, the start-up seconds (the once-per-revision work: the frontend build and the census that
proves the graph) apart from the query seconds (this row's taint and dominance questions), the
Joern version of the installation the backend invokes, and the source bytes read, measured as the
bytes of the files the graph's own census lists. The image digest comes from the environment
(`OUSAST_ENGINE_IMAGE_DIGEST`), set by whoever runs the driver inside the shipped image; E0 and E1
are the ones that refuse a Joern result carrying no digest. Zero source bytes or a nonzero engine
exit marks the annotation failed and puts the cause statement in place of the result, never an
empty column.

The metered runner is the backend's injected-runner path, which on its own neither isolates the
process group nor sets the JVM environment. So `_engine_call` is the real process edge and does
both itself: each command starts in its own process group with the constructed engine environment
(below; `JAVA_TOOL_OPTIONS` carries the heap, read by the forked worker JVM that the `-J` flag never
reaches), and on a timeout the whole group is killed before the timeout is re-raised, so no JVM
outlives the row that gave up on it. The kill is the backend's SIGTERM-then-SIGKILL, followed by an
unconditional SIGKILL to the group: the backend's helper stops once the leader is reaped, and a child
that ignores SIGTERM would outlive it. Neither side of the edge follows this process's locale: the
arguments, the working directory and the environment go over as UTF-8 bytes, and the output is read
as strict UTF-8 ("engine_undecodable" when it is not).

This couples the module to two private names of `cpg/backend.py`, used as they are rather than
copied: `_terminate_group` (the group kill) and `JoernBackend._jvm_env` (the JVM environment). A
change to either there changes this producer's process edge; renaming either breaks the import or
the attribute lookup at once, which the unit tests of the process edge exercise.

The closed input set (task 2.3, after a debug pass of 2026-12-05). An engine handed this process's
environment and the working tree reads two open sets that no key can list: the environment (a run with
`LC_ALL=C` read a function named with a non-ASCII letter as ASCII, answered "dominance_function_unresolved"
with exit 0, and stored it for every later run) and the working tree (git-ignored `.js` files made
joern-parse graph a Python checkout as JavaScript, and "source_file_absent_from_graph" was stored under the
clean checkout's key). So the engine reads exactly three things:

* the export of the keyed commit (`_build_root`): when the checkout is clean, its commit's regular files are
  written byte for byte from git's object store (`ls-tree`, then one `cat-file --batch` stream, never `git
  archive`, which applies end-of-line conversion, filters and `export-ignore`) under a new directory of
  TMPDIR, and the graph is built from there, with or without a store. Symbolic links and gitlinks are no
  files of the commit and are skipped; a path no checkout would write refuses the export, and a refused or
  empty export fails the row as "source_unreadable" (never stored). A dirty checkout is built as it stands,
  with the cache off. The asked subject is still read from the checkout (the Context reads the working tree),
  and git may call a checkout clean that differs from its commit (`--assume-unchanged`, a replace ref): the
  engine then answers about the commit, asked with the subject as read, and both are in the key;
* the asserted image (`OUSAST_ENGINE_IMAGE_DIGEST`), whose installation is also keyed by its bytes;
* the constructed engine environment (`_engine_environment`), keyed but for two unstable entries: from the
  backend's JVM environment only `PATH`, `JAVA_HOME`, `JAVA_TOOL_OPTIONS` (the operator's options, then the
  backend's heap, then `-Dfile.encoding`, `-Dstdout.encoding` and `-Dstderr.encoding` as UTF-8, last so that
  they win), `OUSAST_INCLUDE_TESTS` and `OUSAST_INCLUDE_BUILD_CONFIGS`; pinned `LANG` and `LC_ALL` to
  C.UTF-8 and `TZ` to UTC. The unstable pair is `HOME`, a new empty directory per session, and `TMPDIR`. Neither
  can change an answer: an empty HOME holds nothing to read, and the scratch path reaches no column, since
  a row counts only under the asked file's repository-relative path. A C library without C.UTF-8 would
  leave the pinned locale unmet, so the cache is then off ("off_no_utf8_locale", asked once per process
  in-process, never by a JVM).

What the operator loses: `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS` and `JAVA_OPTS`, any locale or time zone
setting, `NODE_OPTIONS` (astgen), `PHPRC` (php2cpg's interpreter), a HOME of their own, and every other
variable, reach no engine process. JVM options go through `JAVA_TOOL_OPTIONS`, which is keyed; a variable
the backend adds to its JVM environment later is dropped until it is passed on and keyed here (a unit
test fails on it).

The cache (task 2.3; design.md, "Cache"; Requirement 2.8, 5.7). `joern_producer(store)` keeps the
producer's results in a memory store through its blob calls (`put_blob("annotations/joern", ...)`); the
store is handed in, never opened here, and the module's `JOERN` has none, so it reads and writes nothing.
A row's key is the sha256 over the closed input set and the question, read when the row is asked: the
repository (the origin remote, as `memory.repo_key` names it) and the commit checked out, which names
the export; the asked subject -- path, name, span and the file's spans -- with the digest of its content
(the span's lines with the decorators written above them, or the whole file for a module-level subject,
which the file's span structure decides); the asked file's language; what the graph is built from besides the tree, which a change, not
the tree, decides -- the language handed to `backend.build` (the changed files' dominant one, so one head
is built by jssrc2cpg for one change and by joern-parse for another), the installed engine
(`engine_runtime_identity`: every frontend for a build that can go through joern-parse, the declared one
for jssrc2cpg) with the frontend input policy and the operator's `JAVA_TOOL_OPTIONS`, and the heap
setting; the constructed engine environment but for HOME and TMPDIR; per question its family and the
digests of the `.sc` file the backend runs, of the spec and of the parameters it is sent (`_requests`:
`callDepth`, `parameterSources`, `contextEvidence` and the rest); the start-up scripts that shape the
graph (`census.sc`, `overlay.sc`); the digests of this module and of `cpg/backend.py`, which build,
render, send and read the questions; the image digest and the Joern version; the producer version
(version 2 since task 2.5, whose statements and decorator subjects differ from version 1's for the same
input, so no entry of version 1 is served). Any changed part is a miss; there is no other pruning. Two
subjects of one file differ at least in their span, so they never share a key; two module-level
locations of one file are one subject and share one, and so are a decorator line and a body line of one
function. The engine's own graph cache is used as it is. The key names a
commit, so a checkout that differs from it -- a modified tracked file, an untracked file, or a git
that cannot say (`git status --porcelain --untracked-files=all`) -- turns the cache off for the
change: "off_dirty_tree", nothing read and nothing written.

An entry holds its key parts, its outcome, the two columns and the record of the engine run that made
them. A hit returns the columns byte for byte and starts no engine: its row says `provenance.joern.cache`
"hit", has no exit status and zero engine seconds (the run that made the entry stays in the entry,
never in the row), and counts as bytes read the asked file it read to key the row. Two outcomes are
stored. A result: an ok row, rendered flows or "no source-to-sink path" with rendered dominance
answers. A deterministic failure: a reason of `JOERN_STORED_FAILURES` -- the engine's own whole answer
about the subject, given again for the same key -- with its cause statement in both columns, read back
as the same failure (ok false, the stored reason, state "hit"). The three reasons stated as "function
not found in graph" are on that list: each is the engine's own account of a graph built from the keyed
commit. No reason stated as "source could not be read" is: whether a checkout can be read, or its commit
written out under TMPDIR, is the machine's state (permissions, a mount, free space), which no key part
names (Amendment 2). Either is stored only from clean
engine work: every invocation the row stands on (the revision's start-up and the row's own questions)
came back "ok", over a graph of nonzero source bytes that the frontend dropped no file from. Any other
failure, and any row over work that was not clean, is computed again on every run. Without a content
digest in `OUSAST_ENGINE_IMAGE_DIGEST` (unset, a tag, anything not a sha256) nothing is read or stored:
a default would let two images share entries. An entry that is neither a result nor a listed failure
of its key (not JSON, another kind, other key parts, no outcome, a failure statement as a result, a
failure off the list, a failed run) is a miss stated as "unreadable" and logged with its blob name;
`put_blob` never rewrites a present blob, so it stays until a person removes it. Model answers are
keyed by `runner.input_digest`, the sample index and the model version
(`answer_key`, `put_answer`, `get_answer`, in `responses/`); there an unreadable entry raises, since a
miss would buy the same paid call on every run.

Known gaps outside this task, reported rather than papered over:

* The closed list has no statement for "the dominance query ran and found no obligated operation
  in this function" -- the analogue of "no source-to-sink path" for the dominance column -- so that
  column carries an empty list, a clean answer, and the flows column still states its own cause.
* A flow's step text carries only the file's basename (`taint.sc`, `traced`), so a step of
  `packages/x/src/index.ts` reads `index.ts:main:4`. The producer places a flow by its sink's full
  path; the steps between source and sink are rendered as the engine printed them.
* KNOWN GAP of task 2.2: `joern-parse` picks its frontend by the tree's majority language, not by the
  language it is handed, so a Python file of a repository whose committed files are mostly JavaScript or
  TypeScript is graphed as JavaScript and its row fails "source_file_absent_from_graph", stated "function
  not found in graph" (stored: the same commit gives it again). The export removes ignored and untracked
  files from that count, not committed ones. Forcing the frontend needs `cpg/backend.py` (`joern-parse
  --language`, or the frontend directly) and is the maintainer's decision.

Every reason above maps to one statement of the closed list (`_cause_statement`). The list is the four
statements of design.md "Producer `joern`" and the two of Amendment 3 (task 2.5).
"""

from __future__ import annotations

import contextlib
import ctypes
import functools
import hashlib
import json
import locale
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass
from pathlib import Path
from typing import Any

from .. import source
from ..cpg import backend as cpg_backend
from ..cpg.backend import HEAP_ENV, CpgResult, JoernBackend, _terminate_group, engine_runtime_identity, joern_version
from ..memory import MemoryStore, MemoryStoreError, repo_key
from ..memory import image_digest as reference_digest
from ..model.dominance import request_params as dominance_params
from ..model.specs import DominanceSpec, TaintSpec, dominance_specs, taint_specs
from ..model.taint import request_params as taint_params
from ..preprocess import detect_language
from ..semantic.cst import parse_function_nodes
from .producers import Change, Context, Producer, _Absent
from .prover import ProverResult, prove_change

log = logging.getLogger(__name__)

TRACE_VERSION = "1"
TRACE_COLUMNS = ("trace",)
TRACE_CAUSES = ("no entry recognised", "operation not recognised", "call unresolved", "language not supported")
TRACE_UNDECIDED = "to be read"
_CAUSE_BY_REASON = {
    "language_unsupported": "language not supported",
    "no_facts": "language not supported",
    "framework_unrecognised": "no entry recognised",
}
_PROVER_RESULT_KEY = "prover_result"

# Version 2 (task 2.5): a failure to find the asked subject in the graph and an unreadable source have statements of
# their own, and a changed decorator line is asked as the function it decorates. Rows and stored entries of version 1
# say otherwise for the same input; the version is a key part, so none of them is served.
JOERN_VERSION = "2"
JOERN_COLUMNS = ("flows", "dominance")
JOERN_CAUSES = (
    "no source-to-sink path",
    "language not supported",
    "engine did not start",
    "engine timed out",
    "function not found in graph",
    "source could not be read",
)
JOERN_IMAGE_ENV = "OUSAST_ENGINE_IMAGE_DIGEST"
_ENGINE_KEY = "joern_engine"
_QUERY_SCRIPTS = frozenset({"taint.sc", "dominance.sc"})
# The two questions of a row: the `path` taint family and the `access_control` dominance family.
_TAINT_FAMILY = "path"
_DOMINANCE_FAMILY = "access_control"


def _prover_change(change: Change, ctx: Context) -> Change:
    """The change the prover is asked about: its own files, or the Context's patch coordinates.

    `compute_rows` hands producers a change holding only the two revisions; the touched head
    lines are then taken from the patch the Context already computed, as the candidates walk
    takes them.
    """
    if "files" in change:
        return change
    files: dict[str, list[list[int]]] = {path: [list(span) for span in spans] for path, spans in ctx.hunks.items()}
    for path, removals in ctx.deletions.items():
        # A removal sits between head lines `after` and `after + 1`; both lines count as touched.
        files.setdefault(path, []).extend([max(after, 1), max(after, 1) + 1] for after in removals)
    return {
        "base": change["base"],
        "head": change["head"],
        "files": [{"path": path, "head_lines": spans} for path, spans in sorted(files.items())],
    }


def _prover_result(root: Path, change: Change, ctx: Context) -> ProverResult:
    """`prove_change` once per change, kept on the shared Context so nothing re-proves it."""
    if _PROVER_RESULT_KEY not in ctx.__dict__:
        ctx.__dict__[_PROVER_RESULT_KEY] = prove_change(root, _prover_change(change, ctx), ctx)
    result: ProverResult = ctx.__dict__[_PROVER_RESULT_KEY]
    return result


def _changed_function(path: str, line: int, ctx: Context) -> source.FunctionRange | None:
    """The innermost function of `path` containing `line`, selected as the source producer selects it."""
    spans = [span for span in ctx.ranges(path) if span.kind == "function" and span.start <= line <= span.end]
    return min(spans, key=lambda span: span.end - span.start) if spans else None


def _lies_in_changed_function(trace: Mapping[str, Any], span: source.FunctionRange) -> bool:
    """True when the trace's operation or one of its hops lies in the changed function.

    A trace record names functions without their files, so the last hop (the operation's
    function) matches by name and the operation's line by the changed function's span; an
    earlier hop matches by the line of the call it makes inside the span.
    """
    hops = trace.get("hops") or ()
    last = len(hops) - 1
    for index, hop in enumerate(hops):
        if hop.get("function") != span.name:
            continue
        line = trace.get("operation_line") if index == last else hop.get("call_line")
        if line is not None and span.start <= int(line) <= span.end:
            return True
    return False


def _show(value: Any) -> str:
    return "none" if value is None else str(value)


def _guard_line(guard: Mapping[str, Any]) -> str:
    labels = ("scope", "line", "relation", "effect")
    parts = [f"guard {_show(guard.get('kind'))}"]
    parts.extend(f"{label} {_show(guard.get(label))}" for label in labels)
    return "  " + " ".join(parts)


def _render_trace(trace: Mapping[str, Any]) -> str:
    """One trace as ordered text: the entry and boundary, the parameters, each hop with the guards
    before its call, the operation with its line and arguments, the guards required, those that
    dominate, and what is missing."""
    entry = f"entry {_show(trace.get('entry_kind'))} boundary {_show(trace.get('boundary'))} access {_show(trace.get('access'))}"
    lines = [entry]
    lines.extend(f"parameter {_show(name)}" for name in trace.get("parameters") or ())
    for index, hop in enumerate(trace.get("hops") or (), start=1):
        lines.append(f"hop {index} {_show(hop.get('function'))} call line {_show(hop.get('call_line'))}")
        lines.extend(_guard_line(guard) for guard in hop.get("guards_before_call") or ())
    operation = f"operation {_show(trace.get('operation_kind'))} {_show(trace.get('fact_id'))} line {_show(trace.get('operation_line'))}"
    lines.append(operation)
    lines.extend(f"  argument {_show(value)} origin {_show(origin)}" for value, origin in trace.get("arguments") or ())
    lines.append("requires " + (", ".join(_show(kind) for kind in trace.get("requires") or ()) or "none"))
    lines.append("dominating " + (", ".join(_show(kind) for kind in trace.get("dominating") or ()) or "none"))
    lines.append(f"missing {_show(trace.get('missing'))}")
    return "\n".join(lines)


def _select_cause(result: ProverResult, path: str) -> str:
    """One closed-list cause for a location without a trace, or the undecided statement.

    The two fields decide a cause only where a degradation names this location's file and
    carries one of the prover's own reasons; every other case is recorded as "to be read" and
    the gap is reported, not papered over (first check of task 2.1).
    """
    for degradation in result.degradations:
        reason = degradation.get("reason")
        if degradation.get("path") == path and isinstance(reason, str) and reason in _CAUSE_BY_REASON:
            return _CAUSE_BY_REASON[reason]
    return TRACE_UNDECIDED


def _trace(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """The trace texts of the changed function, or one cause statement in place of a result."""
    result = _prover_result(root, change, ctx)
    span = _changed_function(path, line, ctx)
    selected = [trace for trace in result.traces if span is not None and _lies_in_changed_function(trace, span)]
    if selected:
        return {"trace": [_render_trace(trace) for trace in selected]}
    return {"trace": _select_cause(result, path)}


def _trace_producer() -> Producer:
    """The `trace` producer in the existing producer form, plus the run time Requirement 2.4 records.

    The prover runs in-process, so there is no engine exit status apart from the ok/reason pair
    the existing provenance form already records.
    """
    columns = tuple(f"feature.trace.{name}" for name in TRACE_COLUMNS)
    provenance = (
        "provenance.trace.ok",
        "provenance.trace.reason",
        "provenance.trace.version",
        "provenance.trace.bytes_read",
        "provenance.trace.runtime_seconds",
    )

    def guarded(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
        result: dict[str, object] = dict.fromkeys(columns)
        reason: str | None = None
        before = set(ctx.texts)
        started = time.perf_counter()
        try:
            values = _trace(root, change, path, line, ctx)
            if set(values) != set(TRACE_COLUMNS):
                raise ValueError("producer output does not match its columns")
            result.update({f"feature.trace.{key}": value for key, value in values.items()})
        except Exception as error:
            reason = error.reason if isinstance(error, _Absent) else type(error).__name__
        runtime = time.perf_counter() - started
        bytes_read = sum(len(text.encode("utf-8")) for key, text in ctx.texts.items() if key not in before or key == path)
        if reason is None and bytes_read == 0:
            # Requirement 2.5: zero source bytes read is a failure, never an empty annotation.
            reason = "no_source_bytes"
        result.update(
            {
                "provenance.trace.ok": reason is None,
                "provenance.trace.reason": reason,
                "provenance.trace.version": TRACE_VERSION,
                "provenance.trace.bytes_read": bytes_read,
                "provenance.trace.runtime_seconds": runtime,
            }
        )
        return result

    return Producer("trace", TRACE_VERSION, columns + provenance, guarded)


TRACE = _trace_producer()


# --- The joern producer (design.md, "Producer `joern`") ------------------------------------------------------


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


# The reasons stated as "function not found in graph": the engine ran over a graph of nonzero bytes, and its own
# account says the graph does not hold the asked subject -- no method of the file is it, the file has no method at
# all, or the census does not list the file.
_NOT_IN_GRAPH = frozenset({"dominance_function_unresolved", "dominance_scope_empty", "source_file_absent_from_graph"})
# The reason stated as "source could not be read", with what failed after the colon: the checkout (git, the file
# system) or the export of its commit.
_SOURCE_UNREADABLE = "source_unreadable"


def _cause_statement(reason: str) -> str:
    """The closed-list statement a failure hands the driver in place of a result.

    A timeout, an unsupported language, a subject the graph does not hold (`_NOT_IN_GRAPH`) and a source the
    producer could not read (`source_unreadable: ...`) each have their own statement. Every other failure to
    deliver a usable run over the input is stated as "engine did not start", and `provenance.joern.reason`
    names which one it was.
    """
    if reason == "language_unsupported":
        return JOERN_CAUSES[1]
    if reason == "engine_timeout":
        return JOERN_CAUSES[3]
    if reason in _NOT_IN_GRAPH:
        return JOERN_CAUSES[4]
    if reason.startswith(f"{_SOURCE_UNREADABLE}: "):
        return JOERN_CAUSES[5]
    return JOERN_CAUSES[2]


def _version_text() -> str | None:
    """The Joern version of the installation the backend will invoke, or None when there is none."""
    version = joern_version()
    return ".".join(str(part) for part in version) if version is not None else None


@dataclass
class _EngineSession:
    """One revision's engine work: the graph's query handle beside the instrument record."""

    result: CpgResult | None
    meter: _EngineMeter
    image_digest: str | None
    engine_version: str | None
    source_bytes: int
    graph_files: tuple[str, ...]
    reason: str | None = None
    # How many of the meter's outcomes are the start-up's (build, overlays, census): every row stands on them.
    startup_outcomes: int = 0
    # The tree the graph was built from (`_build_root`): the export of the keyed commit, or the working tree.
    build_root: Path | None = None


def _dominant_language(ctx: Context) -> str:
    """The build's declared language: the changed files' dominant one, as the model layer picks it."""
    counts: dict[str, int] = {}
    for path in (*ctx.hunks, *ctx.deletions):
        language = detect_language(ctx.root / path)
        if language != "unknown":
            counts[language] = counts.get(language, 0) + 1
    return max(counts, key=lambda name: (counts[name], name)) if counts else ""


# The frontend input policy every build of this producer uses (`JoernBackend.include_tests` and
# `include_build_configs`, handed to the frontends as `OUSAST_INCLUDE_TESTS` and `OUSAST_INCLUDE_BUILD_CONFIGS`).
_INCLUDE_TESTS = True
_INCLUDE_BUILD_CONFIGS = True
_BUILD_LANGUAGE_KEY = "joern_build_language"


def _build_language(ctx: Context) -> str:
    """The language the head revision's graph is built for, once per change: the value `backend.build` is handed.

    It comes from the change, not the tree: the changed files' dominant language picks the frontend
    (jssrc2cpg for TypeScript, joern-parse for Python), so one head can be built two ways.
    """
    if _BUILD_LANGUAGE_KEY not in ctx.__dict__:
        ctx.__dict__[_BUILD_LANGUAGE_KEY] = _dominant_language(ctx)
    language: str = ctx.__dict__[_BUILD_LANGUAGE_KEY]
    return language


def _graph_files(census: object) -> tuple[str, ...]:
    """The engine's own answer for which files it graphed: the census's file list."""
    if not isinstance(census, Mapping):
        return ()
    names = census.get("file_names")
    if not isinstance(names, Sequence) or isinstance(names, (str, bytes)):
        return ()
    return tuple(str(name) for name in names)


def _same_file(graph_name: str, path: str, root: Path) -> bool:
    """Is the census name this very file? Exact equality after `./` normalisation, never a shared tail.

    `src/index.ts` is not `packages/x/src/index.ts`, and `app.py` is not `webapp.py`. An absolute census
    name counts only when it lies under `root` and is then the same relative path.
    """
    name = graph_name.removeprefix("./")
    wanted = path.removeprefix("./")
    candidate = Path(name)
    if candidate.is_absolute():
        for base in (root, root.resolve()):
            with contextlib.suppress(ValueError):
                return candidate.relative_to(base).as_posix() == wanted
        return False
    return name == wanted


def _file_in_graph(path: str, files: Sequence[str], root: Path) -> bool:
    return any(_same_file(name, path, root) for name in files)


def _source_bytes(root: Path, files: Sequence[str]) -> int:
    """The bytes of the graph's own files, read back from the tree the engine was pointed at."""
    total = 0
    for name in files:
        candidate = Path(name.removeprefix("./"))
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            total += candidate.stat().st_size
        except OSError:
            # A name the engine reports that does not resolve to a readable file is not counted;
            # a graph whose names resolve to nothing reads as zero bytes and fails the annotation.
            continue
    return total


def _dispose(result: CpgResult) -> None:
    if result.cleanup is not None:
        result.cleanup()


# The engine environment (module docstring, "The closed input set"). Passed on from the backend's JVM environment
# and keyed: the search path and the JDK the launchers start, the JVM options (the operator's, the backend's heap,
# and the encodings appended here so that they win), and the frontend input policy. Pinned and keyed: the locale and
# the time zone. Every other variable of the process stays out of every engine process.
_ENGINE_PASSED = ("PATH", "JAVA_HOME", "JAVA_TOOL_OPTIONS", "OUSAST_INCLUDE_TESTS", "OUSAST_INCLUDE_BUILD_CONFIGS")
_UTF8_LOCALE = "C.UTF-8"
_ENGINE_PINNED = (("LANG", _UTF8_LOCALE), ("LC_ALL", _UTF8_LOCALE), ("TZ", "UTC"))
_ENGINE_ENCODINGS = "-Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8"


def _stable_environment(backend: JoernBackend) -> dict[str, str]:
    """The keyed part of the engine environment: built from `backend._jvm_env()`, read now, starting nothing."""
    jvm = backend._jvm_env()
    stable = {name: jvm[name] for name in _ENGINE_PASSED if name in jvm}
    stable["JAVA_TOOL_OPTIONS"] = f"{stable.get('JAVA_TOOL_OPTIONS', '')} {_ENGINE_ENCODINGS}".strip()
    stable.update(_ENGINE_PINNED)
    return stable


def _engine_environment(backend: JoernBackend) -> tuple[dict[str, str], dict[str, str]]:
    """The environment of every engine process of one session: the keyed part and the unstable pair.

    The unstable pair is HOME, a new empty directory made here for the session (the caller removes it), and
    TMPDIR, where the scratch goes. Neither can change an answer: nothing is read from an empty HOME, and the
    scratch path reaches no rendered column, since a row counts only under the asked file's repository-relative
    path (`_about`).
    """
    return _stable_environment(backend), {"HOME": tempfile.mkdtemp(prefix="ousast-home-"), "TMPDIR": tempfile.gettempdir()}


def _session_environment(backend: JoernBackend, ctx: Context) -> Callable[[], dict[str, str]]:
    """The meter's environment for one session, fixed when the session starts; its HOME goes when the change does."""
    stable, unstable = _engine_environment(backend)
    weakref.finalize(ctx, shutil.rmtree, unstable["HOME"], ignore_errors=True)
    handed = {**stable, **unstable}
    return lambda: dict(handed)


def _build_session(root: Path, ctx: Context) -> _EngineSession:
    """Build the head revision's graph once, through JoernBackend, with the instrument on.

    The graph is built from `_build_root` -- the export of the keyed commit for a clean checkout, the working tree
    otherwise -- and every engine process is handed the constructed environment (`_engine_environment`).
    """
    meter = _EngineMeter()
    session = _EngineSession(
        result=None,
        meter=meter,
        image_digest=(os.environ.get(JOERN_IMAGE_ENV) or "").strip() or None,
        engine_version=_version_text(),
        source_bytes=0,
        graph_files=(),
    )
    backend = JoernBackend(runner=meter.runner, include_tests=_INCLUDE_TESTS, include_build_configs=_INCLUDE_BUILD_CONFIGS)
    if not backend.available():
        session.reason = "engine_did_not_start"
        return session
    try:
        root = session.build_root = _build_root(root, ctx)
    except _ExportRefused as error:
        session.reason = f"{_SOURCE_UNREADABLE}: {error}"
        return session
    # The injected runner skips the backend's own environment, so the meter hands on the constructed one: the
    # heap in `JAVA_TOOL_OPTIONS` reaches the forked worker JVM that the `-J` flag does not, and nothing else
    # of this process reaches any engine process.
    try:
        meter.environment = _session_environment(backend, ctx)
    except OSError as error:
        # The checkout was read; what failed is the engine's HOME under TMPDIR, so no engine process is started.
        session.reason = f"engine_did_not_start: no home directory for the engine ({type(error).__name__}: {error})"[:240]
        return session
    result = backend.build(root, language=_build_language(ctx))
    if result is None:
        session.reason = _failure_reason(meter, refused=backend.last_failure)
        return session
    census = result.run("census", {})
    if census is None:
        _dispose(result)
        session.reason = _failure_reason(meter)
        return session
    files = _graph_files(census)
    if not files:
        # A graph the census cannot list is one the engine read nothing into: zero source bytes.
        _dispose(result)
        session.reason = "no_source_bytes"
        return session
    session.result = result
    session.graph_files = files
    session.source_bytes = _source_bytes(root, files)
    session.startup_outcomes = len(meter.outcomes)
    if result.cleanup is not None:
        # The scratch outlives the queries of this revision and no one else reclaims it; it goes
        # when the shared Context does, which is after the last row of the change is computed.
        weakref.finalize(ctx, result.cleanup)
    return session


def _engine_session(root: Path, ctx: Context) -> _EngineSession:
    """The head revision's engine session, built once per revision and kept on the shared Context."""
    if _ENGINE_KEY not in ctx.__dict__:
        ctx.__dict__[_ENGINE_KEY] = _build_session(root, ctx)
    session: _EngineSession = ctx.__dict__[_ENGINE_KEY]
    return session


_INVENTORY_DONE = "operation_inventory_complete"
_SCOPED_KINDS = ("function", "anonymous")


@dataclass(frozen=True)
class _Asked:
    """The subject of one row's two questions: a file, and the span of the changed code in it.

    `start` and `end` are the `function` or `anonymous` source span of the function whose decorators
    hold the location (design.md, Amendment 4), else the innermost such span holding it; `name` is that
    span's name for a `function` and empty otherwise, and it is what both queries are sent. `head` is
    where the subject's text starts: its first decorator line, or `start` when none is written above it.
    Rows are still placed by `start` and `end`, the function's own lines. With no such span the location
    is module-level: `start`, `end` and `head` are None and `spans` lists every function and anonymous
    span of the file, whose lines are then outside the subject.
    """

    path: str
    name: str
    start: int | None
    end: int | None
    spans: tuple[tuple[int, int], ...] = ()
    head: int | None = None


# Decorators (design.md, Amendment 4). A source span starts at the `def` or at the method's name, never at the
# decorators written above it: Python's tree holds them beside the function in a `decorated_definition`, TypeScript's
# beside the method in the class body, and a TypeScript class field holds those of the arrow function that is its
# value. A JavaScript method holds its own, so its span already starts at them.
_DECORATOR = "decorator"
_DECORATED_HOLDERS = frozenset({"decorated_definition", "public_field_definition", "field_definition"})
_DECORATORS_KEY = "joern_decorators"


@dataclass(frozen=True)
class _Decorated:
    """A function with decorators written above it: the first decorator line, and the function's own first and last."""

    first: int
    start: int
    end: int


def _decorators_above(node: Any) -> int | None:
    """The first line of the decorators written above a function's syntax node, or None when none is.

    They are the decorators of the node itself, of the node that holds it with them (`_DECORATED_HOLDERS`), and the
    decorators directly before that holder among its siblings, comments between them allowed.
    """
    holder = node.parent if node.parent is not None and node.parent.type in _DECORATED_HOLDERS else node
    owners = (node,) if holder is node else (holder, node)
    found = [child for owner in owners for child in owner.named_children if child.type == _DECORATOR]
    sibling = holder.prev_named_sibling
    while sibling is not None and sibling.type in (_DECORATOR, "comment"):
        if sibling.type == _DECORATOR:
            found.append(sibling)
        sibling = sibling.prev_named_sibling
    start = int(node.start_point[0]) + 1
    first = min((int(decorator.start_point[0]) + 1 for decorator in found), default=start)
    return first if first < start else None


def _decorated(path: str, ctx: Context) -> tuple[_Decorated, ...]:
    """The functions of `path` with decorators written above them, once per file and change.

    Read from the same parser as the source spans (`semantic.cst`); a file without a grammar, or one the parser
    rejects, has none, and its decorator lines keep the module-level rule.
    """
    found: dict[str, tuple[_Decorated, ...]] = ctx.__dict__.setdefault(_DECORATORS_KEY, {})
    if path not in found:
        language = source.canonical_language(detect_language(ctx.root / path))
        decorated = []
        for node in parse_function_nodes(path, ctx.read(path), language):
            first = _decorators_above(node)
            if first is not None:
                decorated.append(_Decorated(first, int(node.start_point[0]) + 1, int(node.end_point[0]) + 1))
        found[path] = tuple(decorated)
    return found[path]


def _innermost(spans: Sequence[source.FunctionRange]) -> source.FunctionRange | None:
    return min(spans, key=lambda candidate: candidate.end - candidate.start) if spans else None


def _subject_span(line: int, scoped: Sequence[source.FunctionRange], decorated: Sequence[_Decorated]) -> source.FunctionRange | None:
    """The span the question is about: the function whose decorators hold `line`, else the innermost span holding it.

    A decorator line belongs to the function it decorates (Amendment 4), even when another function's span holds it
    (a decorated function nested in another, an arrow written inside a decorator's arguments).
    """
    owners = {(item.start, item.end) for item in decorated if item.first <= line < item.start}
    by_decorator = _innermost([span for span in scoped if (span.start, span.end) in owners])
    return by_decorator or _innermost([span for span in scoped if span.start <= line <= span.end])


def _asked(path: str, line: int, ctx: Context) -> _Asked:
    """The asked subject of `path:line`, from the source's own ranges (the producer's question, not the engine's)."""
    scoped = [span for span in ctx.ranges(path) if span.kind in _SCOPED_KINDS]
    spans = tuple((span.start, span.end) for span in scoped)
    decorated = _decorated(path, ctx)
    normalised = path.removeprefix("./")
    span = _subject_span(line, scoped, decorated)
    if span is None:
        return _Asked(normalised, "", None, None, spans)
    head = min((item.first for item in decorated if (item.start, item.end) == (span.start, span.end)), default=span.start)
    return _Asked(normalised, span.name if span.kind == "function" else "", span.start, span.end, spans, head)


def _line(value: object) -> int | None:
    """A row's line as an integer, or None when it carries none (missing, empty, unparsable or -1)."""
    if isinstance(value, bool):
        return None
    try:
        number = int(str(value).strip())
    except ValueError:
        return None
    return number if number >= 0 else None


def _about(asked: _Asked, file: object, line: object, column: str) -> bool:
    """Is this row about the asked subject? Its own file must be the asked file, its own line in the span.

    Both scripts answer about a superset of the question (`filename.endsWith(file)`, every method of
    the name, the whole file for an empty name), so every row is checked against the subject here. A
    row in the asked file that carries no line cannot be placed, and fails the row as `<column>_row_unlocated`.
    """
    if str(file or "").removeprefix("./") != asked.path:
        return False
    number = _line(line)
    if number is None:
        raise _Absent(f"{column}_row_unlocated")
    if asked.start is None or asked.end is None:
        return not any(start <= number <= end for start, end in asked.spans)
    return asked.start <= number <= asked.end


def _listed(rows: object, query: str) -> Sequence[object]:
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise _Absent(f"{query}_answer_not_a_list")
    return rows


def _taint_rows(rows: object) -> list[Mapping[str, object]]:
    """The taint answer's flow rows, or a failure when the payload is not a whole answer.

    The flow mode always closes its answer with the `operation_inventory_complete` marker, even
    when it enumerated nothing (`taint.sc`, `rowsFor`); an answer without it cannot mean "no path".
    It cannot be a cut-short answer either: this producer's backend has no execution budget, so no
    session transport and no deadline, and the single-request script prints its whole answer as one
    JSON line between the fences. A killed or timed-out query comes back as no answer at all
    (`JoernBackend.query`, `extract_payload`), so a list without the marker is the whole answer of a
    script that did not close it, the same on every run of that script and those parameters. A row
    that names a `kind` is a separate export -- the operation inventory -- never a flow.
    """
    listed = _listed(rows, "taint")
    if not any(isinstance(row, Mapping) and row.get("kind") == _INVENTORY_DONE for row in listed):
        raise _Absent("taint_inventory_missing")
    return [row for row in listed if isinstance(row, Mapping) and "kind" not in row]


def _resolved(asked: _Asked, rows: Sequence[Mapping[str, object]]) -> None:
    """Fail unless the engine's context rows show the graph holds the asked subject, in the asked file.

    A `context_method` row counts only with the asked file's exact path and a `[startLine, endLine]`
    that overlaps the asked span (engine and source end lines differ, so never equality). For a named
    span its `function` must be the name; for an anonymous span its `startLine` must lie inside the
    span, or among the subject's decorators (`[head, start)`): Joern starts a decorated TypeScript
    method or accessor at its first decorator (measured in the image, 2026-12-06: `read` 5-11 for a
    method named on line 9). The overlap still holds such a row to the method's own lines, so an arrow
    written inside a decorator's arguments, which ends before the method starts, never resolves it.
    At module level any method of the exact file will do. An operation row's `opMethod` is the
    script's attribution, not the graph's account of what it holds, and does not resolve anything.
    """
    methods = [row for row in rows if row.get("kind") == "context_method" and str(row.get("path", "")).removeprefix("./") == asked.path]
    if asked.start is None or asked.end is None:
        if methods:
            return
        raise _Absent("dominance_function_unresolved")
    first = asked.start if asked.head is None else min(asked.head, asked.start)
    for row in methods:
        start, end = _line(row.get("startLine")), _line(row.get("endLine"))
        if start is None or end is None or start > asked.end or end < asked.start:
            continue
        if asked.name and str(row.get("function", "")) == asked.name:
            return
        if not asked.name and first <= start <= asked.end:
            return
    raise _Absent("dominance_function_unresolved")


def _dominance_rows(rows: object, asked: _Asked) -> list[Mapping[str, object]]:
    """The dominance answer's operation rows, or a failure when it does not answer about the asked subject.

    Asked with `contextEvidence=true`, the answer carries a `context_summary` row and one
    `context_method` row per method of the files the script matched; without the summary it cannot say
    whether the function was there. A `context_scope_empty` boundary says the file holds no method, and
    a subject no context row of its own file places (`_resolved`) is one the graph does not hold.
    """
    listed = _listed(rows, "dominance")
    mapped = [row for row in listed if isinstance(row, Mapping)]
    if not any(row.get("kind") == "context_summary" for row in mapped):
        raise _Absent("dominance_context_missing")
    if any(row.get("kind") == "context_boundary" and str(row.get("reason", "")).startswith("context_scope_empty") for row in mapped):
        raise _Absent("dominance_scope_empty")
    _resolved(asked, mapped)
    return [row for row in mapped if "kind" not in row]


def _texts(value: object) -> list[str]:
    """A list of strings from a query field: anything that is not a sequence of entries holds none."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return []
    return [str(item) for item in value]


def _sanitizers_on_path(steps: Sequence[str], spec: TaintSpec) -> tuple[str, ...]:
    """The spec's sanitizer calls that appear on the traced steps, in spec order.

    The engine's own test for a cleansing call is the name opening an argument list; the traced
    steps carry each node's code, so the same test decides which names the path passes through.
    """
    return tuple(name for name in spec.sanitizers if any(f"{name}(" in step for step in steps))


def _render_flow(flow: Mapping[str, object], spec: TaintSpec) -> str:
    """One flow as ordered text: the source, each step with its file and line, the sink, the
    sanitizers on the path, and whether the engine found the flow sanitized."""
    steps = _texts(flow.get("trace"))
    lines = [f"source {_show(flow.get('source'))} kind {_show(flow.get('sourceKind'))}"]
    lines.extend(f"step {index} {step}" for index, step in enumerate(steps, start=1))
    lines.append(
        f"sink {_show(flow.get('sink'))} file {_show(flow.get('sinkFile'))} "
        f"line {_show(flow.get('sinkLine'))} method {_show(flow.get('sinkMethod'))}"
    )
    sanitizers = _sanitizers_on_path(steps, spec)
    lines.append("sanitizers " + (", ".join(sanitizers) or "none"))
    lines.append(f"sanitized {'yes' if flow.get('sanitized') else 'no'}")
    return "\n".join(lines)


def _render_dominance(row: Mapping[str, object]) -> str:
    """One dominance answer as ordered text: the operation, each guard, and whether a guard
    discharges it -- the query's own answer, its `dominatingGuards` list."""
    guards = _texts(row.get("dominatingGuards"))
    lines = [
        f"operation {_show(row.get('operation'))} file {_show(row.get('opFile'))} "
        f"line {_show(row.get('opLine'))} method {_show(row.get('opMethod'))}"
    ]
    lines.extend(f"guard {guard}" for guard in guards)
    lines.append(f"guard dominates {'yes' if guards else 'no'}")
    return "\n".join(lines)


def _flows(rows: object, spec: TaintSpec, asked: _Asked) -> list[str] | str:
    """The asked subject's rendered flows: those whose sink lies in it, or the no-path statement."""
    kept = [row for row in _taint_rows(rows) if _about(asked, row.get("sinkFile"), row.get("sinkLine"), "taint")]
    if not kept:
        # A RESULT of a query that ran for a subject the graph resolved, over a graph whose census
        # lists this location's file, and answered with a list.
        return JOERN_CAUSES[0]
    return [_render_flow(row, spec) for row in kept]


def _dominance_site(row: Mapping[str, object]) -> tuple[object, object]:
    """Where a dominance row sits in the asked file: its carrier call when it has one, else the operation.

    `dominance.sc` (`rowFor`) fills `viaFile`/`viaLine` with the call that carried an operation of
    another module here, and leaves them empty for an operation the region's own file holds.
    """
    if str(row.get("viaLine") or "").strip():
        return row.get("viaFile"), row.get("viaLine")
    return row.get("opFile"), row.get("opLine")


def _dominance(rows: object, asked: _Asked) -> list[str]:
    """The asked subject's dominance answers; an empty list is a clean answer, not a failure."""
    kept = [row for row in _dominance_rows(rows, asked) if _about(asked, *_dominance_site(row), "dominance")]
    return [_render_dominance(row) for row in kept]


def _requests(taint_spec: TaintSpec, dominance_spec: DominanceSpec, asked: _Asked) -> dict[str, dict[str, object]]:
    """The parameters each question is sent: what `_joern` sends and what the cache key records.

    Dominance is asked with `contextEvidence=true`, so its answer carries the engine's own account of
    the methods the graph holds (`_dominance_rows`); taint with `trace=true`, so a flow carries its steps.
    """
    return {
        "dominance": {**dominance_params(dominance_spec, function=asked.name, file=asked.path), "contextEvidence": "true"},
        "taint": taint_params(taint_spec, function=asked.name, file=asked.path, trace=True),
    }


def _own_failure(meter: _EngineMeter, since: int) -> str | None:
    """The reason this row's own invocations failed, or None when every one of them came back "ok"."""
    if any(outcome != "ok" for outcome in meter.outcomes[since:]):
        return _failure_reason(meter, since)
    return None


def _joern(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """The flows and the dominance answer of the changed function, or one failure raised as its reason."""
    language = source.canonical_language(detect_language(ctx.root / path))
    taint_spec = taint_specs(language=language).get(_TAINT_FAMILY)
    dominance_spec = dominance_specs(language=language).get(_DOMINANCE_FAMILY)
    if taint_spec is None or dominance_spec is None:
        raise _Absent("language_unsupported")
    session = _engine_session(root, ctx)
    if session.result is None:
        raise _Absent(session.reason or "engine_did_not_start")
    if session.source_bytes == 0:
        # Requirement 2.5, checked before anything else is believed: a graph whose own file names read
        # back as zero bytes is one the instrument cannot show was built from this tree.
        raise _Absent("no_source_bytes")
    if not _file_in_graph(path, session.graph_files, session.build_root or root):
        # The engine's own census says the graph never read this file, so no query about it can
        # mean anything; "no path" would read as a clean result over an input nobody opened.
        raise _Absent("source_file_absent_from_graph")
    asked = _asked(path, line, ctx)
    requests = _requests(taint_spec, dominance_spec, asked)
    # Dominance first: its context rows are the engine's own account of whether the graph holds the
    # asked subject, and the taint flow query has no such account (module docstring).
    since = len(session.meter.outcomes)
    answers = session.result.run("dominance", requests["dominance"])
    failed = _own_failure(session.meter, since)
    if answers is None or failed is not None:
        raise _Absent(failed or _failure_reason(session.meter, since))
    dominance = _dominance(answers, asked)
    since = len(session.meter.outcomes)
    rows = session.result.run("taint", requests["taint"])
    failed = _own_failure(session.meter, since)
    if rows is None or failed is not None:
        raise _Absent(failed or _failure_reason(session.meter, since))
    return {"flows": _flows(rows, taint_spec, asked), "dominance": dominance}


def _engine_row(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """One row computed by the engine: the two columns and the instrument Requirement 2.4 records.

    Start-up seconds are the session's once-per-revision engine work, so every row of a revision
    records the same start-up beside its own query seconds. The instrument columns are filled from
    the session the compute left on the Context even when the compute failed, because a failed run
    is exactly the one whose bytes, exit status and times have to be shown.
    """
    result: dict[str, object] = dict.fromkeys(f"feature.joern.{name}" for name in JOERN_COLUMNS)
    reason: str | None = None
    before = _query_seconds(ctx)
    try:
        values = _joern(root, change, path, line, ctx)
        if set(values) != set(JOERN_COLUMNS):
            raise ValueError("producer output does not match its columns")
        result.update({f"feature.joern.{key}": value for key, value in values.items()})
    except (subprocess.CalledProcessError, OSError) as error:
        # The checkout could not be read (git failing on the tree is the shape a mount the
        # container user cannot open takes): say so, not the exception's class name.
        reason = _unreadable_source(error)
    except Exception as error:
        reason = error.reason if isinstance(error, _Absent) else type(error).__name__
    session = ctx.__dict__.get(_ENGINE_KEY)
    meter = session.meter if session is not None else None
    bytes_read = session.source_bytes if session is not None else 0
    if reason is None and bytes_read == 0:
        # Requirement 2.5: zero source bytes read is a failure, never an empty annotation.
        reason = "no_source_bytes"
    if reason is not None:
        # The cause statement stands in place of the result in both columns: a failed annotation
        # is never empty, and never carries a result computed over an input it did not read.
        statement = _cause_statement(reason)
        result["feature.joern.flows"] = statement
        result["feature.joern.dominance"] = statement
    result.update(
        {
            "provenance.joern.ok": reason is None,
            "provenance.joern.reason": reason,
            "provenance.joern.version": JOERN_VERSION,
            "provenance.joern.bytes_read": bytes_read,
            "provenance.joern.image_digest": (os.environ.get(JOERN_IMAGE_ENV) or "").strip() or None,
            "provenance.joern.joern_version": _version_text(),
            "provenance.joern.exit_status": meter.exit_status if meter is not None else None,
            "provenance.joern.startup_seconds": round(meter.startup_seconds, 3) if meter is not None else 0.0,
            "provenance.joern.query_seconds": round((meter.query_seconds - before) if meter is not None else 0.0, 3),
        }
    )
    return result


# --- The cache through the memory store (design.md, "Cache"; Requirement 2.8, 5.7) ---------------------------

JOERN_CACHE_PREFIX = "annotations/joern"
ANSWER_CACHE_PREFIX = "responses"
JOERN_CACHE_STATES = (
    "hit",  # the row is the stored entry, a result or a listed failure: no engine started for it
    "stored",  # a miss: the engine computed a result or a listed failure over clean engine work, now stored
    "not_stored",  # a miss whose row is not kept: a failure off the list, or engine work that was not clean
    "unreadable",  # the entry under the key is no result or listed failure of this key: the engine computed the row
    "store_error",  # the store refused the read or the write: the engine computed the row
    "off_no_store",  # the producer was given no store
    "off_no_image_digest",  # OUSAST_ENGINE_IMAGE_DIGEST names no content digest
    "off_no_repository",  # the checkout names no origin remote or no commit
    "off_dirty_tree",  # git status lists a change or an untracked file, or git could not say: nothing read or written
    "off_no_key",  # the key could not be formed: no spec for the language, an unreadable source or script
    "off_no_utf8_locale",  # the C library has no C.UTF-8, so the engine's pinned locale does not hold: nothing read or written
)
# The failures the engine gives again for the same key (maintainer decision, 2026-12-05). Each is the engine's
# whole answer about the asked subject, kept only when every invocation the row stands on exited 0 over a whole
# graph of nonzero bytes (`_clean_work`). Any other reason -- a timeout, an exit status, an engine that did not
# start, a refused build, an unreadable source, no source bytes, an exception's name -- is computed again.
JOERN_STORED_FAILURES = (
    "dominance_function_unresolved",
    "source_file_absent_from_graph",
    "dominance_scope_empty",
    "dominance_context_missing",
    "taint_row_unlocated",
    "dominance_row_unlocated",
    "taint_answer_not_a_list",
    "dominance_answer_not_a_list",
    "taint_inventory_missing",
)
_JOERN_ENTRY = "joern_annotation"
_ANSWER_ENTRY = "hunt_answer"
_STARTUP_SCRIPTS = ("census", "overlay")
_ENGINE_RECORD = ("bytes_read", "image_digest", "joern_version", "exit_status", "startup_seconds", "query_seconds")
_IDENTITY_KEY = "joern_cache_identity"
_REVISION_KEY = "joern_cache_revision"
_CLEAN_KEY = "joern_cache_tree_clean"
_BUILD_IDENTITY_KEY = "joern_cache_build"
_CONTENT_DIGEST = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
_REQUEST_DIGEST = re.compile(r"[0-9a-f]{64}")


class CacheEntryUnreadable(MemoryStoreError):
    """An entry under a cache key that is not a readable entry of that kind and key: never taken as a result."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    """One byte form per JSON value: sorted keys, no spaces, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _plain(value: object) -> object:
    """A spec as JSON values: a dataclass by its fields, a mapping by its items, a sequence as a list."""
    if is_dataclass(value) and not isinstance(value, type):
        return {spec_field.name: _plain(getattr(value, spec_field.name)) for spec_field in fields(value)}
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _locale_available(name: str) -> bool:
    """Can the C library load the locale `name`? Asked in-process (`newlocale`, then `freelocale`): nothing starts."""
    try:
        libc = ctypes.CDLL(None)
        newlocale, freelocale = libc.newlocale, libc.freelocale
    except (OSError, AttributeError):
        return False
    newlocale.restype, newlocale.argtypes = ctypes.c_void_p, (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p)
    freelocale.restype, freelocale.argtypes = None, (ctypes.c_void_p,)
    handle = newlocale(1 << locale.LC_CTYPE, name.encode("ascii"), None)
    if not handle:
        return False
    freelocale(handle)
    return True


@functools.cache
def _has_utf8_locale() -> bool:
    """Is the engine's pinned locale there? Once per process. Without it a JVM falls back to ASCII names and output,
    whatever `LC_ALL` says, so its answers are not the ones the key describes."""
    return _locale_available(_UTF8_LOCALE)


def _image_digest() -> str | None:
    """The engine image's content digest from `OUSAST_ENGINE_IMAGE_DIGEST` as 64 hex, or None.

    Docker prints an image id as `sha256:<hex>`, podman as the bare hex, a pinned reference reads
    `<name>@sha256:<hex>`: one content, one key. A tag (`openultrasast:dev`) or any other value names no
    content -- two different images would share entries under it -- so it keys nothing.
    """
    match = _CONTENT_DIGEST.fullmatch(reference_digest((os.environ.get(JOERN_IMAGE_ENV) or "").strip()))
    return match.group(1) if match else None


def _git_bytes(root: Path, *args: str, timeout: float = 60) -> bytes | None:
    """The bytes git printed about the checkout, or None when git failed, could not be started, or did not answer
    in time. `--no-optional-locks`: asking about a checkout never rewrites its index."""
    try:
        done = subprocess.run(["git", "--no-optional-locks", "-C", str(root), *args], capture_output=True, check=False, timeout=timeout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _git_output(root: Path, *args: str) -> str | None:
    """What git printed about the checkout as UTF-8 text, or None when git gave no answer or printed bytes that are
    not UTF-8. Read as bytes and decoded here, never in the locale's encoding, so nothing raises into the run."""
    printed = _git_bytes(root, *args)
    if printed is None:
        return None
    try:
        return printed.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _git_line(root: Path, *args: str) -> str | None:
    """git's one-line answer about the checkout, or None when git gives none."""
    return (_git_output(root, *args) or "").strip() or None


def _tree_clean(root: Path, ctx: Context) -> bool:
    """Does git call the checkout its commit? Once per change; a git that cannot say is never a yes.

    A clean checkout is built from the export of its commit (`_build_root`), which the key names. A dirty
    one -- a modified tracked file or an untracked one (`git status --porcelain --untracked-files=all`) --
    is built from its working tree, which no key part names, so the cache is off for it.
    """
    if _CLEAN_KEY not in ctx.__dict__:
        status = _git_output(root, "status", "--porcelain", "--untracked-files=all")
        ctx.__dict__[_CLEAN_KEY] = status is not None and not status.strip()
    clean: bool = ctx.__dict__[_CLEAN_KEY]
    return clean


def _repository_identity(root: Path, ctx: Context) -> tuple[str, str] | None:
    """The repository and the commit checked out, once per change, or None when either cannot be named.

    The repository is the origin remote as the store names repositories (`memory.repo_key`: host, owner
    and name, credentials dropped); the commit is HEAD's full id, which the Context proves is the change's
    head before any source is read.
    """
    if _IDENTITY_KEY not in ctx.__dict__:
        origin = _git_line(root, "config", "--get", "remote.origin.url")
        revision = _revision(root, ctx)
        identity: tuple[str, str] | None = None
        if origin is not None and revision is not None:
            with contextlib.suppress(ValueError):
                identity = (repo_key(origin), revision)
        ctx.__dict__[_IDENTITY_KEY] = identity
    found: tuple[str, str] | None = ctx.__dict__[_IDENTITY_KEY]
    return found


def _revision(root: Path, ctx: Context) -> str | None:
    """The commit checked out, once per change: the one the key names and the one the export writes out.

    `--no-replace-objects`, here and in the export: a replace ref makes an id name other content on one machine
    only, and the key must name the content every machine reads under that id.
    """
    if _REVISION_KEY not in ctx.__dict__:
        ctx.__dict__[_REVISION_KEY] = _git_line(root, "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}")
    revision: str | None = ctx.__dict__[_REVISION_KEY]
    return revision


# The export of the keyed commit (module docstring, "The closed input set").
_EXPORT_PREFIX = "ousast-export-"
_EXPORT_TIMEOUT = 900  # seconds: the backend's own build ceiling (`BUILD_TIMEOUT_SECONDS`)
_EXPORT_CHUNK = 1 << 20  # a blob is streamed to its file a MiB at a time, never held whole
# The modes of a regular file in a tree, and the permissions its exported file gets. Every other mode is no file of
# the commit: 120000 a symbolic link, 160000 a gitlink (another repository's commit).
_EXPORT_MODES = {b"100644": 0o644, b"100755": 0o755}


class _ExportRefused(Exception):
    """The keyed commit could not be written out for the engine: the row fails as `source_unreadable` and is never stored."""


def _export_path(path: bytes) -> bytes:
    """A tree path as it is written under the export, or a refusal for one no checkout would write."""
    parts = path.split(b"/")
    if path.startswith(b"/") or any(part in (b"", b".", b"..") or part.lower() == b".git" for part in parts):
        raise _ExportRefused(f"the commit names a path no checkout would write: {path!r}")
    return path


def _export_entries(root: Path, revision: str) -> list[tuple[int, bytes, int, bytes]]:
    """The commit's regular files as (permissions, blob id, size, path), as `git ls-tree` lists them.

    `-z` keeps each path the bytes git stores, `-l` gives each blob's size, `--full-tree` lists the whole commit
    whatever directory git runs in. Symbolic links and gitlinks are skipped.
    """
    listing = _git_bytes(root, "--no-replace-objects", "ls-tree", "-r", "-z", "-l", "--full-tree", revision, timeout=_EXPORT_TIMEOUT)
    if listing is None:
        raise _ExportRefused(f"git ls-tree could not list commit {revision}")
    entries = []
    for record in filter(None, listing.split(b"\0")):
        meta, _, path = record.partition(b"\t")
        parts = meta.split()
        if len(parts) != 4:
            raise _ExportRefused(f"git ls-tree printed an entry that is not one: {record[:120]!r}")
        mode, kind, oid, size = parts
        if kind == b"blob" and mode in _EXPORT_MODES:
            if not size.isdigit():
                raise _ExportRefused(f"git ls-tree printed no size for blob {oid.decode('ascii', 'replace')}")
            entries.append((_EXPORT_MODES[mode], oid, int(size), _export_path(path)))
    return entries


def _write_blob(stream: Any, base: bytes, permissions: int, oid: bytes, size: int, path: bytes) -> None:
    """Copy one blob from the `git cat-file --batch` stream into its new file under `base`, a chunk at a time."""
    header = stream.readline()
    if header.split() != [oid, b"blob", str(size).encode("ascii")]:
        raise _ExportRefused(f"git cat-file answered {header[:120]!r} for blob {oid.decode('ascii', 'replace')}")
    destination = os.path.join(base, path)
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, permissions)
    with os.fdopen(descriptor, "wb") as handle:
        remaining = size
        while remaining:
            chunk = stream.read(min(remaining, _EXPORT_CHUNK))
            if not chunk:
                raise _ExportRefused(f"git cat-file stopped inside blob {oid.decode('ascii', 'replace')}")
            handle.write(chunk)
            remaining -= len(chunk)
    if stream.read(1) != b"\n":
        raise _ExportRefused(f"git cat-file did not close blob {oid.decode('ascii', 'replace')}")


def _write_blobs(root: Path, target: Path, entries: Sequence[tuple[int, bytes, int, bytes]]) -> None:
    """Every listed blob from one `git cat-file --batch` stream into its file under `target`.

    The blob ids go in through an unlinked temporary file and the contents come out of one pipe, one blob after
    another, a chunk at a time: only the listing (ids, sizes, paths) is held in memory, never a blob whole. A git
    that hangs is killed at the backend's build ceiling, which reads as a stream that stopped.
    """
    with tempfile.TemporaryFile() as requests:
        requests.write(b"".join(oid + b"\n" for _, oid, _, _ in entries))
        requests.seek(0)
        process = subprocess.Popen(  # noqa: S603 -- git with fixed arguments and the commit's own blob ids
            ["git", "--no-optional-locks", "--no-replace-objects", "-C", str(root), "cat-file", "--batch"],
            stdin=requests,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    watchdog = threading.Timer(_EXPORT_TIMEOUT, process.kill)
    watchdog.start()
    try:
        base = os.fsencode(target)
        for permissions, oid, size, path in entries:
            _write_blob(process.stdout, base, permissions, oid, size, path)
    finally:
        watchdog.cancel()
        process.kill()
        if process.stdout is not None:
            process.stdout.close()
        process.wait()


def _export_commit(root: Path, revision: str) -> Path:
    """Write the commit's regular files, byte for byte as git stores them, under a new directory of TMPDIR.

    Raw blobs, never `git archive` or a checkout: those apply end-of-line conversion, filters and `export-ignore`,
    all of which the checkout's own configuration decides. A commit with no regular file, a refused path, a stream
    that stops, or a file system without room for the commit's bytes refuses the export, and nothing is left behind.
    """
    entries = _export_entries(root, revision)
    if not entries:
        raise _ExportRefused(f"commit {revision} holds no regular file")
    try:
        target = Path(tempfile.mkdtemp(prefix=_EXPORT_PREFIX))
    except OSError as error:
        raise _ExportRefused(f"no directory for the export ({type(error).__name__}: {error})") from error
    try:
        needed, free = sum(size for _, _, size, _ in entries), shutil.disk_usage(target).free
        if needed > free:
            raise _ExportRefused(f"the export needs {needed} bytes and {target.parent} has {free} free")
        _write_blobs(root, target, entries)
    except (OSError, ValueError) as error:
        shutil.rmtree(target, ignore_errors=True)
        raise _ExportRefused(f"writing the export failed ({type(error).__name__}: {error})") from error
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return target


def _build_root(root: Path, ctx: Context) -> Path:
    """The tree the graph is built from: an export of the keyed commit when the checkout is clean, else the checkout.

    A clean checkout is still a superset of its commit -- git-ignored files, a file `--assume-unchanged` or
    `--skip-worktree` hides from git status, symbolic links, a gitlink's files -- and the frontend reads all of
    it (joern-parse picks its language by the tree's majority), so the engine is handed the commit itself, with or
    without a store. A dirty checkout is built as it stands, with the cache off (`off_dirty_tree`). The export
    goes when the change does.
    """
    if not _tree_clean(root, ctx):
        return root
    revision = _revision(root, ctx)
    if revision is None:
        raise _ExportRefused("git names no commit for HEAD")
    export = _export_commit(root, revision)
    weakref.finalize(ctx, shutil.rmtree, export, ignore_errors=True)
    return export


def _subject_digest(asked: _Asked, text: str) -> str:
    """The digest of the asked subject's own source: its lines with the decorators written above them, or the whole
    file at module level.

    A function's decorators are part of the question about it (Amendment 4): an edited `@login_required` over the same
    span is other content. A module-level subject is the file's lines outside every function and anonymous span, so
    the file's whole span structure decides it, and its digest is the whole file's.
    """
    if asked.start is None or asked.end is None:
        return _sha256(text.encode("utf-8"))
    first = asked.start if asked.head is None else asked.head
    return _sha256("\n".join(text.splitlines()[first - 1 : asked.end]).encode("utf-8"))


def _question(family: str, query: str, spec: object, params: Mapping[str, object], queries: Path) -> dict[str, object]:
    """One question of the row: its family, the digests of the script the backend runs, of the spec, and of
    the parameters the question is sent (`_requests`)."""
    return {
        "family": family,
        "query": query,
        "query_digest": _sha256((queries / f"{query}.sc").read_bytes()),
        "spec_digest": _sha256(_canonical(_plain(spec))),
        "params_digest": _sha256(_canonical(_plain(params))),
    }


def _code_digests() -> dict[str, str]:
    """The digests of the code that builds, sends and reads the questions, read from the installed files now.

    This module renders the parameters and reads the answers; `cpg/backend.py` filters and renders the
    parameters onto the command line and parses the fenced payload. `JoernBackend.graph_identity` keys
    the graph cache on its own module's bytes the same way.
    """
    return {
        "annotations": _sha256(Path(__file__).read_bytes()),
        "backend": _sha256(Path(cpg_backend.__file__).read_bytes()),
    }


# The build languages the backend hands to their own frontend and to no other (`cpg/backend.py`, `_build_impl`:
# jssrc2cpg, and no joern-parse fallback). Every other language can reach `joern-parse`, which picks the frontend by
# the tree's majority language -- PHP too, when its sharded php2cpg build yields no graph without naming a failure.
_OWN_FRONTEND = frozenset({"javascript", "typescript"})


def _build_identity(ctx: Context) -> dict[str, str]:
    """What the head revision's graph is built from besides the tree, once per change.

    The language `backend.build` is handed (`_build_language`), which picks the frontend and the build
    path; the installed engine as the backend's own graph cache names it (`engine_runtime_identity`: the
    launcher, the joern-cli jar, the frontends' jars and launchers, the jssrc2cpg retention adaptation and
    astgen, the frontend input policy, and the operator's `JAVA_TOOL_OPTIONS`) -- for a build that can go
    through `joern-parse`, every frontend (`language=None`), since joern-parse may run another frontend than
    the declared one; and the heap setting the backend reads (`OPENULTRASAST_CPG_HEAP_MB`), because nothing here
    shows that a JVM short of memory always fails rather than answering less. The heap also reaches the engine
    as the `-J-Xmx` flag on the command line, which the keyed environment does not carry, so it stays here.
    """
    if _BUILD_IDENTITY_KEY not in ctx.__dict__:
        language = _build_language(ctx)
        frontend = language if language.lower() in _OWN_FRONTEND else None
        engine = engine_runtime_identity(include_tests=_INCLUDE_TESTS, include_build_configs=_INCLUDE_BUILD_CONFIGS, language=frontend)
        ctx.__dict__[_BUILD_IDENTITY_KEY] = {"language": language, "engine": engine, "heap_mb": (os.environ.get(HEAP_ENV) or "").strip()}
    identity: dict[str, str] = ctx.__dict__[_BUILD_IDENTITY_KEY]
    return identity


def _joern_key_parts(path: str, line: int, ctx: Context, image: str, identity: tuple[str, str]) -> dict[str, object]:
    """Everything the row's answer depends on, as JSON values, read now (design.md, "Cache").

    The repository and the revision; the asked subject (path, name, span and the file's spans) and the
    digest of its content; the asked file's language; what the graph is built from besides the tree
    (`_build_identity`: the build language, the installed engine for it, the JVM options and the heap);
    the environment every engine process is handed, but for its unstable HOME and TMPDIR
    (`_stable_environment`); per question its family and the digests of the script the backend runs, of the spec and of the
    parameters it is sent; the start-up scripts that shape the graph; the digests of this module and of
    `cpg/backend.py`; the image digest and the Joern version; the producer version, whose change voids
    the producer's stored annotations. Scripts and modules are read from where the backend and the
    interpreter read them, at call time.
    """
    language = source.canonical_language(detect_language(ctx.root / path))
    taint_spec = taint_specs(language=language).get(_TAINT_FAMILY)
    dominance_spec = dominance_specs(language=language).get(_DOMINANCE_FAMILY)
    if taint_spec is None or dominance_spec is None:
        raise _Absent("language_unsupported")
    asked = _asked(path, line, ctx)
    requests = _requests(taint_spec, dominance_spec, asked)
    queries = Path(cpg_backend.QUERIES_DIR)
    repository, revision = identity
    return {
        "producer": "joern",
        "producer_version": JOERN_VERSION,
        "repository": repository,
        "revision": revision,
        "path": asked.path,
        "subject": {"name": asked.name, "start": asked.start, "end": asked.end, "spans": [list(span) for span in asked.spans]},
        "content": _subject_digest(asked, ctx.read(path)),
        "language": language,
        "build": _build_identity(ctx),
        # A plain backend of the class the session builds with: no runner, never built, nothing started. Only its
        # JVM environment is read; the session hands its engine processes the same (`_engine_environment`).
        "engine_environment": _stable_environment(
            cpg_backend.JoernBackend(include_tests=_INCLUDE_TESTS, include_build_configs=_INCLUDE_BUILD_CONFIGS)
        ),
        "questions": [
            _question(_TAINT_FAMILY, "taint", taint_spec, requests["taint"], queries),
            _question(_DOMINANCE_FAMILY, "dominance", dominance_spec, requests["dominance"], queries),
        ],
        "startup_scripts": {name: _sha256((queries / f"{name}.sc").read_bytes()) for name in _STARTUP_SCRIPTS},
        "code": _code_digests(),
        "image_digest": image,
        "joern_version": _version_text(),
    }


@dataclass(frozen=True)
class _Key:
    """A row's entry in a store: the blob name and the key parts it is the digest of."""

    store: MemoryStore
    name: str
    parts: dict[str, object]


@dataclass
class _CacheSlot:
    """What the cache did for one row (`JOERN_CACHE_STATES`; "miss" until the row is settled), under which key."""

    state: str
    key: _Key | None = None


def _cache_slot(store: MemoryStore | None, root: Path, path: str, line: int, ctx: Context) -> _CacheSlot:
    """The row's key, or why the cache is off for it. Reads the source and the scripts; starts no engine."""
    if store is None:
        return _CacheSlot("off_no_store")
    image = _image_digest()
    if image is None:
        return _CacheSlot("off_no_image_digest")
    if not _has_utf8_locale():
        return _CacheSlot("off_no_utf8_locale")
    identity = _repository_identity(root, ctx)
    if identity is None:
        return _CacheSlot("off_no_repository")
    if not _tree_clean(root, ctx):
        return _CacheSlot("off_dirty_tree")
    try:
        parts = _joern_key_parts(path, line, ctx, image, identity)
        name = _sha256(_canonical(parts))
    except Exception as error:
        # The engine computes this row and states its own failure (an unsupported language, an unreadable
        # source); the cache only stays out of it, and never raises into the run.
        log.debug("joern cache: no key for %s:%s (%s)", path, line, type(error).__name__)
        return _CacheSlot("off_no_key")
    return _CacheSlot("miss", _Key(store, name, parts))


def _read_entry(store: MemoryStore, prefix: str, name: str, kind: str, parts: Mapping[str, object]) -> dict[str, Any] | None:
    """The entry stored under `<prefix>/<name>`, or None when there is none.

    An entry that is not JSON, not of this kind, or stored for other key parts raises
    CacheEntryUnreadable naming the blob: it is never taken as a result. `put_blob` does not rewrite
    a present blob, so such an entry stays until a person removes it.
    """
    data = store.get_blob(prefix, name, verify=False)
    if data is None:
        return None
    where = f"{prefix}/{name}"
    try:
        entry = json.loads(data)
    except ValueError as error:
        raise CacheEntryUnreadable(f"{where} is not JSON ({type(error).__name__})") from error
    if not isinstance(entry, dict) or entry.get("kind") != kind:
        raise CacheEntryUnreadable(f"{where} is not a {kind} entry")
    if entry.get("key") != parts:
        raise CacheEntryUnreadable(f"{where} was stored for other key parts")
    return entry


def _put_entry(store: MemoryStore, prefix: str, name: str, kind: str, parts: Mapping[str, object], body: Mapping[str, object]) -> None:
    store.put_blob(prefix, _canonical({"kind": kind, "key": parts, **body}), name=name)


def _is_texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_result(columns: Mapping[str, object]) -> bool:
    """Rendered flows or the no-path statement, and rendered dominance answers: what an ok row carries."""
    flows, dominance = columns["flows"], columns["dominance"]
    return (flows == JOERN_CAUSES[0] or (_is_texts(flows) and bool(flows))) and _is_texts(dominance)


def _stored(entry: Mapping[str, Any], where: str) -> tuple[dict[str, object], str | None]:
    """The two columns of a stored entry and its reason (None for a result), or CacheEntryUnreadable.

    Every entry records the engine run that made it, exited 0 over a nonzero number of source bytes. A
    result (`outcome` "result") has no reason and holds what an ok row carries. A failure (`outcome`
    "failure") names a reason of `JOERN_STORED_FAILURES` and holds that reason's cause statement in both
    columns. Anything else -- a failure statement held as a result, a failure off the list, a reason
    beside a result, no outcome -- is unreadable, never a result and never a failure.
    """
    columns, engine = entry.get("columns"), entry.get("engine")
    if not isinstance(columns, Mapping) or set(columns) != set(JOERN_COLUMNS):
        raise CacheEntryUnreadable(f"{where} holds no flows and dominance columns")
    record = engine if isinstance(engine, Mapping) else {}
    exit_status, bytes_read = record.get("exit_status"), record.get("bytes_read")
    if not (type(exit_status) is int and exit_status == 0 and type(bytes_read) is int and bytes_read > 0):
        raise CacheEntryUnreadable(f"{where} records no clean engine run")
    kept = {"flows": columns["flows"], "dominance": columns["dominance"]}
    outcome, reason = entry.get("outcome"), entry.get("reason")
    if outcome == "result" and reason is None and _is_result(columns):
        return kept, None
    listed = isinstance(reason, str) and reason in JOERN_STORED_FAILURES
    if outcome == "failure" and listed and kept["flows"] == kept["dominance"] == _cause_statement(str(reason)):
        return kept, str(reason)
    raise CacheEntryUnreadable(f"{where} holds neither a result nor a listed failure")


def _hit_row(columns: Mapping[str, object], reason: str | None, parts: Mapping[str, object], path: str, ctx: Context) -> dict[str, object]:
    """A row read back from the store: a result, or a listed failure with its reason (`reason`).

    No engine ran for it: no exit status and no engine seconds, never the stored run's, which stays in
    the entry. The bytes read are the asked file's, read now to key the row.
    """
    return {
        "feature.joern.flows": columns["flows"],
        "feature.joern.dominance": columns["dominance"],
        "provenance.joern.ok": reason is None,
        "provenance.joern.reason": reason,
        "provenance.joern.version": JOERN_VERSION,
        "provenance.joern.bytes_read": len(ctx.read(path).encode("utf-8")),
        "provenance.joern.image_digest": (os.environ.get(JOERN_IMAGE_ENV) or "").strip() or None,
        "provenance.joern.joern_version": parts.get("joern_version"),
        "provenance.joern.exit_status": None,
        "provenance.joern.startup_seconds": 0.0,
        "provenance.joern.query_seconds": 0.0,
    }


def _cached_row(slot: _CacheSlot, path: str, ctx: Context) -> dict[str, object] | None:
    """The stored entry as this row, or None for the engine to compute it; the slot's state says which and why."""
    key = slot.key
    if key is None:
        return None
    where = f"{JOERN_CACHE_PREFIX}/{key.name}"
    try:
        entry = _read_entry(key.store, JOERN_CACHE_PREFIX, key.name, _JOERN_ENTRY, key.parts)
        stored = None if entry is None else _stored(entry, where)
    except CacheEntryUnreadable as error:
        log.warning("joern cache: %s; the engine computes the row and the entry stays for a person to remove", error)
        slot.state = "unreadable"
        return None
    except Exception as error:
        # A producer never raises into the run, and an S3 backend raises its SDK's own errors, not MemoryStoreError.
        log.warning("joern cache: reading %s failed (%s: %s); the engine computes the row", where, type(error).__name__, error)
        slot.state = "store_error"
        return None
    if stored is None:
        return None
    slot.state = "hit"
    columns, reason = stored
    return _hit_row(columns, reason, key.parts, path, ctx)


def _outcome_count(ctx: Context) -> int:
    """How many engine outcomes the meter holds before this row: where the row's own invocations start."""
    session = ctx.__dict__.get(_ENGINE_KEY)
    return len(session.meter.outcomes) if session is not None else 0


def _clean_work(ctx: Context, since: int) -> bool:
    """Did every engine invocation the row stands on come back "ok", over a whole graph?

    The row stands on the revision's start-up (build, overlays, census: a build retried after a failed
    attempt is not clean) and on its own questions, the invocations from `since` on; another row's
    timeout is not this row's. A graph the frontend dropped a file from (`CpgResult.unparsed`) is not
    whole, and the drop can be intermittent (`cpg/backend.py`, `_unparsed_files`): the backend's own
    graph cache refuses to seal such a graph, and neither a result nor a failure over one is stored.
    Nonzero source bytes are the entry's own check (`_stored`), made before anything is stored.
    """
    session = ctx.__dict__.get(_ENGINE_KEY)
    if session is None or session.result is None or session.result.unparsed:
        return False
    outcomes = session.meter.outcomes
    return all(outcome == "ok" for outcome in (*outcomes[: session.startup_outcomes], *outcomes[since:]))


def _keep(slot: _CacheSlot, row: Mapping[str, object], clean: bool) -> None:
    """Store an engine-made row under its key: a result or a listed failure, made by clean engine work (`clean`).

    The entry is checked as a later read checks it (`_stored`), so a failure off the list, or a row from
    a run that did not exit 0 over nonzero bytes, is never stored.
    """
    key = slot.key
    if slot.state != "miss" or key is None:
        return
    entry = {
        "outcome": "result" if row.get("provenance.joern.ok") is True else "failure",
        "reason": row.get("provenance.joern.reason"),
        "columns": {name: row[f"feature.joern.{name}"] for name in JOERN_COLUMNS},
        "engine": {name: row[f"provenance.joern.{name}"] for name in _ENGINE_RECORD},
    }
    try:
        if not clean:
            raise CacheEntryUnreadable("engine work that was not clean")
        _stored(entry, f"{JOERN_CACHE_PREFIX}/{key.name}")  # what a later read would refuse is not stored
    except CacheEntryUnreadable:
        slot.state = "not_stored"
        return
    try:
        _put_entry(key.store, JOERN_CACHE_PREFIX, key.name, _JOERN_ENTRY, key.parts, entry)
    except Exception as error:
        # As for a read: the row stands as the engine computed it, and the store's failure is said, not raised.
        log.warning("joern cache: storing %s/%s failed (%s: %s)", JOERN_CACHE_PREFIX, key.name, type(error).__name__, error)
        slot.state = "store_error"
        return
    slot.state = "stored"


def joern_producer(store: MemoryStore | None = None) -> Producer:
    """The `joern` producer in the existing producer form, with the instrument Requirement 2.4 records.

    Given a store, it is the cache of Requirement 2.8: a row whose key the store holds is read back and
    starts no engine, and a row the engine computed is stored when it is a result or a listed failure
    (`JOERN_STORED_FAILURES`) made by clean engine work. `provenance.joern.cache` says which
    (`JOERN_CACHE_STATES`), `provenance.joern.cache_key` under which key. Without a store -- the
    module's `JOERN` -- nothing is read or written.
    """
    columns = tuple(f"feature.joern.{name}" for name in JOERN_COLUMNS)
    provenance = (
        "provenance.joern.ok",
        "provenance.joern.reason",
        "provenance.joern.version",
        "provenance.joern.bytes_read",
        "provenance.joern.image_digest",
        "provenance.joern.joern_version",
        "provenance.joern.exit_status",
        "provenance.joern.startup_seconds",
        "provenance.joern.query_seconds",
        "provenance.joern.cache",
        "provenance.joern.cache_key",
    )

    def guarded(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
        slot = _cache_slot(store, root, path, line, ctx)
        row = _cached_row(slot, path, ctx)
        if row is None:
            since = _outcome_count(ctx)
            row = _engine_row(root, change, path, line, ctx)
            _keep(slot, row, _clean_work(ctx, since))
        row["provenance.joern.cache"] = slot.state
        row["provenance.joern.cache_key"] = slot.key.name if slot.key is not None else None
        return row

    return Producer("joern", JOERN_VERSION, columns + provenance, guarded)


def _unreadable_source(error: subprocess.CalledProcessError | OSError) -> str:
    """The reason for a source tree the producer could not read, with what failed in its own words."""
    if isinstance(error, subprocess.CalledProcessError):
        stderr = error.stderr.decode("utf-8", "replace") if isinstance(error.stderr, bytes) else str(error.stderr or "")
        said = next((line.strip() for line in stderr.splitlines() if line.strip()), "")
        command = " ".join(str(part) for part in error.cmd[:1]) if isinstance(error.cmd, list) else str(error.cmd)
        detail = f"{command} exited {error.returncode}" + (f": {said[:160]}" if said else "")
    else:
        detail = f"{type(error).__name__}: {error}"[:200]
    return f"{_SOURCE_UNREADABLE}: {detail}"


def _query_seconds(ctx: Context) -> float:
    """The meter's query seconds at the start of this row, so the row records only its own questions."""
    session = ctx.__dict__.get(_ENGINE_KEY)
    return session.meter.query_seconds if session is not None else 0.0


JOERN = joern_producer()


# --- Model answers: the request digest, the sample index, the model version ----------------------------------


def _answer_parts(request_digest: str, sample: int, model_version: str) -> dict[str, object]:
    """The key parts of one model answer, each checked: a wrong part would key the wrong answer."""
    if not isinstance(request_digest, str) or not _REQUEST_DIGEST.fullmatch(request_digest):
        raise ValueError("the request digest is the 64-hex sha256 runner.input_digest computes")
    if isinstance(sample, bool) or not isinstance(sample, int) or sample < 0:
        raise ValueError("the sample index is a non-negative integer")
    if not isinstance(model_version, str) or not model_version.strip():
        raise ValueError("the model version names the model that answered")
    return {"request": request_digest, "sample": sample, "model_version": model_version}


def answer_key(request_digest: str, sample: int, model_version: str) -> str:
    """The store key of one model answer (design.md, "Cache"): the request digest the runner computes
    (`runner.input_digest`), the sample index and the model version. Any changed part is another key."""
    return _sha256(_canonical(_answer_parts(request_digest, sample, model_version)))


def put_answer(store: MemoryStore, request_digest: str, sample: int, model_version: str, answer: Mapping[str, Any]) -> str:
    """Store one model answer, a JSON object, under its key in `responses/`; return the key.

    A key already present is not rewritten (`put_blob`): a key names one answer.
    """
    parts = _answer_parts(request_digest, sample, model_version)
    name = _sha256(_canonical(parts))
    _put_entry(store, ANSWER_CACHE_PREFIX, name, _ANSWER_ENTRY, parts, {"answer": dict(answer)})
    return name


def get_answer(store: MemoryStore, request_digest: str, sample: int, model_version: str) -> dict[str, Any] | None:
    """The stored model answer of this key, or None when the store holds none.

    An unreadable entry raises CacheEntryUnreadable naming the blob instead of reading as a miss: a
    miss would buy the same paid call on every run, because `put_blob` never replaces the entry.
    """
    parts = _answer_parts(request_digest, sample, model_version)
    name = _sha256(_canonical(parts))
    entry = _read_entry(store, ANSWER_CACHE_PREFIX, name, _ANSWER_ENTRY, parts)
    if entry is None:
        return None
    answer = entry.get("answer")
    if not isinstance(answer, dict):
        raise CacheEntryUnreadable(f"{ANSWER_CACHE_PREFIX}/{name} holds no answer")
    return answer

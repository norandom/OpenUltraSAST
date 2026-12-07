"""The Joern producer's row computed by the engine (design.md, "Producer `joern`").

The `joern` producer builds the head revision's graph once per build language of a change through `JoernBackend`
(`engine_session`) and asks, per changed function, the taint query with the `path` spec of the file's language and
the dominance query with the `access_control` spec. It hands the driver either the ordered text (`engine_answers`) or
one cause from its closed list (`shared`). The cache around this row is `cache_key` and `cache`.

The reason names the failure that produced the row: the instrument keeps every invocation's
outcome in order, and a row is failed by the last failed invocation of its own work (the session's
build for a build failure, this row's two questions otherwise), never by an earlier row's. Any
outcome other than "ok" among this row's own invocations fails it, even when the backend still
handed back rows: a graph split into shards answers from the shards that ran, and an answer from
half a graph is not an answer about the subject.

Known gaps outside this task, reported rather than papered over:

* The closed list has no statement for "the dominance query ran and found no obligated operation
  in this function" -- the analogue of "no source-to-sink path" for the dominance column -- so that
  column carries an empty list, a clean answer, and the flows column still states its own cause.
* A flow's step text carries only the file's basename (`taint.sc`, `traced`), so a step of
  `packages/x/src/index.ts` reads `index.ts:main:4`. The producer places a flow by its sink's full
  path; the steps between source and sink are rendered as the engine printed them.

The graph that answers a row is the one built for the row's own file's language (task 2.9,
`engine_session._asked_build`), once per build language of a change: a Python row and a TypeScript row of one change
are each asked of a graph that can hold their file. Since task 2.7 the backend tells `joern-parse` the declared
language, so a Python file in a repository of mostly JavaScript and TypeScript is graphed as Python. A language the
backend cannot name is refused by name for its own rows only ("engine_build_refused: ..."), and the row's record
(bytes read, exit status, start-up) is that of its own session, or empty when no session answered it.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from ... import source
from ..producers import Change, Context, _Absent
from . import asked_subject, shared
from .engine_answers import _dominance, _flows
from .engine_edge import _EngineMeter, _failure_reason
from .engine_session import _asked_build, _engine_session, _file_in_graph, _row_session


def _own_failure(meter: _EngineMeter, since: int) -> str | None:
    """The reason this row's own invocations failed, or None when every one of them came back "ok"."""
    if any(outcome != "ok" for outcome in meter.outcomes[since:]):
        return _failure_reason(meter, since)
    return None


def _joern(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """The flows and the dominance answer of the changed function, or one failure raised as its reason."""
    language = source.canonical_language(shared.detect_language(ctx.root / path))
    taint_spec = shared.taint_specs(language=language).get(shared._TAINT_FAMILY)
    dominance_spec = shared.dominance_specs(language=language).get(shared._DOMINANCE_FAMILY)
    if taint_spec is None or dominance_spec is None:
        raise _Absent("language_unsupported")
    session = _engine_session(root, ctx, _asked_build(ctx, path))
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
    asked = asked_subject._asked(path, line, ctx)
    requests = shared._requests(taint_spec, dominance_spec, asked)
    # Dominance first: its context rows are the engine's own account of whether the graph holds the
    # asked subject, and the taint flow query has no such account (`engine_answers`, module docstring).
    since = len(session.meter.outcomes)
    answers = session.result.run("dominance", requests["dominance"])
    failed = _own_failure(session.meter, since)
    if answers is None or failed is not None:
        raise _Absent(failed or _failure_reason(session.meter, since))
    # The graph's name of the subject: Joern's numbered name of a repeated method (`value1` for a setter after
    # its getter), which the taint query needs to answer about it at all (`engine_answers._resolved`).
    dominance, function = _dominance(answers, asked)
    taint_request = shared._requests(taint_spec, dominance_spec, asked, function)["taint"]
    since = len(session.meter.outcomes)
    rows = session.result.run("taint", taint_request)
    failed = _own_failure(session.meter, since)
    if rows is None or failed is not None:
        raise _Absent(failed or _failure_reason(session.meter, since))
    return {"flows": _flows(rows, taint_spec, asked), "dominance": dominance}


def _engine_row(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
    """One row computed by the engine: the two columns and the instrument Requirement 2.4 records.

    Start-up seconds are the session's once-per-build engine work, so every row answered by one session
    records that session's start-up beside its own query seconds, and a row of another language records
    its own session's. The instrument columns are filled from the row's own session (`_row_session`)
    even when the compute failed, because a failed run is exactly the one whose bytes, exit status and
    times have to be shown; a row no session answered (an unsupported language) shows none.
    """
    result: dict[str, object] = dict.fromkeys(f"feature.joern.{name}" for name in shared.JOERN_COLUMNS)
    reason: str | None = None
    before = _query_seconds(ctx, path)
    try:
        values = _joern(root, change, path, line, ctx)
        if set(values) != set(shared.JOERN_COLUMNS):
            raise ValueError("producer output does not match its columns")
        result.update({f"feature.joern.{key}": value for key, value in values.items()})
    except (subprocess.CalledProcessError, OSError) as error:
        # The checkout could not be read (git failing on the tree is the shape a mount the
        # container user cannot open takes): say so, not the exception's class name.
        reason = _unreadable_source(error)
    except Exception as error:
        reason = error.reason if isinstance(error, _Absent) else type(error).__name__
    session = _row_session(ctx, path)
    meter = session.meter if session is not None else None
    bytes_read = session.source_bytes if session is not None else 0
    if reason is None and bytes_read == 0:
        # Requirement 2.5: zero source bytes read is a failure, never an empty annotation.
        reason = "no_source_bytes"
    if reason is not None:
        # The cause statement stands in place of the result in both columns: a failed annotation
        # is never empty, and never carries a result computed over an input it did not read.
        statement = shared._cause_statement(reason)
        result["feature.joern.flows"] = statement
        result["feature.joern.dominance"] = statement
    result.update(
        {
            "provenance.joern.ok": reason is None,
            "provenance.joern.reason": reason,
            "provenance.joern.version": shared.JOERN_VERSION,
            "provenance.joern.bytes_read": bytes_read,
            "provenance.joern.image_digest": (os.environ.get(shared.JOERN_IMAGE_ENV) or "").strip() or None,
            "provenance.joern.joern_version": shared._version_text(),
            "provenance.joern.exit_status": meter.exit_status if meter is not None else None,
            "provenance.joern.startup_seconds": round(meter.startup_seconds, 3) if meter is not None else 0.0,
            "provenance.joern.query_seconds": round((meter.query_seconds - before) if meter is not None else 0.0, 3),
        }
    )
    return result


def _unreadable_source(error: subprocess.CalledProcessError | OSError) -> str:
    """The reason for a source tree the producer could not read, with what failed in its own words."""
    if isinstance(error, subprocess.CalledProcessError):
        stderr = error.stderr.decode("utf-8", "replace") if isinstance(error.stderr, bytes) else str(error.stderr or "")
        said = next((line.strip() for line in stderr.splitlines() if line.strip()), "")
        command = " ".join(str(part) for part in error.cmd[:1]) if isinstance(error.cmd, list) else str(error.cmd)
        detail = f"{command} exited {error.returncode}" + (f": {said[:160]}" if said else "")
    else:
        detail = f"{type(error).__name__}: {error}"[:200]
    return f"{shared._SOURCE_UNREADABLE}: {detail}"


def _query_seconds(ctx: Context, path: str) -> float:
    """The row's own session's query seconds at the start of this row, so the row records only its own questions."""
    session = _row_session(ctx, path)
    return session.meter.query_seconds if session is not None else 0.0

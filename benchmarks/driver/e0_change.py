"""One change of E0: its head checked out, its rows computed, and what the instrument read (tasks.md 4.1).

A change is checked out as the runner's `hunt_change` checks one out: a fresh detached worktree of the book's clone,
proven to be the change's head with nothing modified, removed afterwards. `compute_rows` then fills its rows with every
registered producer and the cached Joern producer. What E0 keeps of each row is its instrument: the state of both
annotations (`hunt/annotation_state.py`), the bytes read, the exit status, the times and the cache state, and the build
language whose engine session answered the row, so start-up is counted once per session, not once per row.

The run's engine processes are counted by a Python audit hook on every process this process starts
(`counting_processes`), not by the producer's own meter: a second run that starts no engine shows zero here whatever
the producer believes.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from benchmarks.driver import e0_operations, e0_report
from openultrasast import source
from openultrasast.hunt.annotation_state import PRODUCERS, AnnotationState, annotation_state, covers, labelled_state
from openultrasast.hunt.annotations.asked_subject import _decorators_above
from openultrasast.hunt.annotations.engine_session import _build_language
from openultrasast.hunt.producers import Producer, compute_rows
from openultrasast.hunt.table import FeatureTable, canonical_json, provenance_names
from openultrasast.preprocess import LANGUAGE_BY_EXTENSION, detect_language
from openultrasast.semantic.cst import parse_function_nodes

# ---- the processes this run starts ----

_ENGINE_PROGRAMS = frozenset({"joern", "joern-parse", "java", "astgen"})
_counters: list[Counter[str]] = []
_hooked = False


def _program(arguments: object) -> str:
    """The program a `subprocess.Popen` audit event starts, by its file name."""
    first = arguments[0] if isinstance(arguments, Sequence) and not isinstance(arguments, (str, bytes)) and arguments else arguments
    if not isinstance(first, (str, bytes, os.PathLike)):
        return "?"
    words = os.fsdecode(first).split()
    return os.path.basename(words[0]) if words else "?"


def _audit(event: str, arguments: tuple[Any, ...]) -> None:
    if event == "subprocess.Popen" and _counters:
        _counters[-1][_program(arguments[1])] += 1


def is_engine(program: str) -> bool:
    """Is this program one the engine starts: Joern's launchers, a frontend (`*2cpg`), the JVM, astgen?"""
    return program in _ENGINE_PROGRAMS or program.removesuffix(".sh").endswith("2cpg")


def engine_processes(counted: Mapping[str, int]) -> dict[str, int]:
    return {program: count for program, count in sorted(counted.items()) if is_engine(program)}


@contextlib.contextmanager
def counting_processes() -> Iterator[Counter[str]]:
    """Count every process this process starts while the block runs, by program (a `subprocess.Popen` audit hook).

    An audit hook cannot be removed, so one is installed per process and counts only while a block is open.
    """
    global _hooked
    if not _hooked:
        sys.addaudithook(_audit)
        _hooked = True
    counted: Counter[str] = Counter()
    _counters.append(counted)
    try:
        yield counted
    finally:
        _counters.remove(counted)


# ---- the checkout ----


class CheckoutFailed(RuntimeError):
    """The change's head could not be checked out as a clean worktree of its clone."""


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args], capture_output=True, check=False)
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise CheckoutFailed(f"git {args[0]} exited {done.returncode}" + (f": {said[0][:160]}" if said else ""))
    return done.stdout.decode("utf-8", "replace")


@contextlib.contextmanager
def checkout(clone: Path, head: str) -> Iterator[Path]:
    """The change's head in a fresh detached worktree of its clone under TMPDIR, proven to be that commit with nothing
    modified or untracked, and removed afterwards. A sparse clone is refused rather than reconfigured."""
    if _git(clone, "config", "--default", "false", "--get", "core.sparseCheckout").strip() == "true":
        raise CheckoutFailed("the clone is a sparse checkout: its worktree would hold only part of the commit")
    with tempfile.TemporaryDirectory(prefix="ousast-e0-") as scratch:
        root = Path(scratch) / "head"
        _git(clone, "worktree", "prune")
        _git(clone, "worktree", "add", "--detach", "--quiet", str(root), head)
        try:
            if _git(root, "rev-parse", "HEAD").strip() != head:
                raise CheckoutFailed("head_mismatch")
            if _git(root, "status", "--porcelain", "--untracked-files=all").strip():
                raise CheckoutFailed("the fresh worktree is not clean")
            yield root
        finally:
            with contextlib.suppress(CheckoutFailed):
                _git(clone, "worktree", "remove", "--force", str(root))


# ---- the row's instrument ----


def _build_of(root: Path, path: str) -> str:
    """The build language whose engine session answers a row of `path`, as the Joern producer groups it."""
    try:
        return str(_build_language(detect_language(root / path)))
    except OSError:
        return "unknown"


def _count(value: object) -> int:
    return len(value) if isinstance(value, list) else 0


def row_digest(row: Mapping[str, Any], producer: str) -> str:
    """The sha256 of one producer's annotation in one row, as `annotation_digest` reads it: its feature columns, its
    success flag and its reason code. Two runs compare a row by it (`e0_compare`, requirement 5.7)."""
    columns = sorted(name for name in row if name.startswith(f"feature.{producer}."))
    payload = [[name, row[name]] for name in columns]
    payload.append([row.get(f"provenance.{producer}.ok"), e0_report.reason_code(row.get(f"provenance.{producer}.reason"))])
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def row_record(root: Path, row: Mapping[str, Any]) -> dict[str, Any]:
    """What E0 keeps of one row: where it is, its label, and per producer the annotation state, the digest of the
    annotation and the instrument."""
    record: dict[str, Any] = {
        "path": row.get("path"),
        "line": row.get("line"),
        "label": row.get("label"),
        "function": row.get("feature.source.function"),
        "build_language": _build_of(root, str(row.get("path"))),
    }
    for producer in PRODUCERS:
        state = annotation_state(row, producer)
        instrument = {name: row.get(f"provenance.{producer}.{name}") for name in provenance_names(producer)}
        record[producer] = {**instrument, "state": state.state, "statement": state.statement, "reason": state.reason}
        record[producer]["annotation_digest"] = row_digest(row, producer)
    record["trace"]["traces"] = _count(row.get("feature.trace.trace"))
    record["joern"]["flows"] = _count(row.get("feature.joern.flows"))
    record["joern"]["dominance"] = _count(row.get("feature.joern.dominance"))
    return record


def _outcome(row: Mapping[str, Any]) -> list[Any]:
    """Per producer, whether the row's annotation succeeded and its reason's code (`e0_report.reason_code`)."""
    return [[row.get(f"provenance.{p}.ok"), e0_report.reason_code(row.get(f"provenance.{p}.reason"))] for p in PRODUCERS]


def annotation_digest(rows: Sequence[Mapping[str, Any]]) -> str:
    """The sha256 of the two annotations of every row, as the driver would be handed them, with each producer's success
    flag and reason code: what a second run must give again byte for byte (requirement 5.7). The instrument (bytes
    read, exit status, times, cache state) is left out, since a second run answered from the store differs there, and
    so are the words of a reason after its code, which can name a scratch path."""
    columns = ("feature.trace.trace", "feature.joern.flows", "feature.joern.dominance")
    payload = [[row.get("path"), row.get("line"), *(row.get(column) for column in columns), _outcome(row)] for row in rows]
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _cause(row: Mapping[str, Any]) -> str:
    """Why a row's engine session ran as it did: "answered", or the row's recorded reason code, whatever it is."""
    if row.get("ok") is True:
        return "answered"
    return e0_report.reason_code(row.get("reason")) or str(row.get("statement") or "failed")


def _session_evidence(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    paths = sorted({str(row["input_proof_path"]) for row in rows if row.get("input_proof_path")})

    def maximum(name: str) -> int:
        return max((int(row.get(name) or 0) for row in rows), default=0)

    def total(name: str) -> int:
        return sum(int(row.get(name) or 0) for row in rows)

    return {
        "input_proof_path": paths[0] if paths else None,
        "input_proof_bytes": maximum("input_proof_bytes"),
        "source_bytes": maximum("bytes_read"),
        "graph_bytes": maximum("graph_bytes"),
        "questions_started": total("questions_started"),
        "questions_answered": total("questions_answered"),
    }


def _session(build_language: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """One engine session of a change, from its rows: start-up once (every row of a session repeats it), the queries
    summed, the exit statuses and the source bytes the rows carry, and the recorded cause of the rows that started it
    (Amendment 18: a second run says why it rebuilt a session). A row answered from the store started nothing."""
    engine = [
        row for row in rows if row.get("cache") != "hit" and (row.get("exit_status") is not None or (row.get("startup_seconds") or 0) > 0)
    ]
    record = {
        "build_language": build_language,
        "rows": len(rows),
        "answered_from_store": sum(1 for row in rows if row.get("cache") == "hit"),
        "started": bool(engine),
        "startup_seconds": max((float(row.get("startup_seconds") or 0.0) for row in engine), default=0.0),
        "query_seconds": round(sum(float(row.get("query_seconds") or 0.0) for row in engine), 3),
        "exit_statuses": sorted({int(row["exit_status"]) for row in engine if row.get("exit_status") is not None}),
        "source_bytes": max((int(row.get("bytes_read") or 0) for row in engine), default=0),
        "causes": dict(sorted(Counter(_cause(row) for row in engine).items())),
    }
    record.update(_session_evidence(engine))
    return record


def sessions(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    by_language: dict[str, list[Mapping[str, Any]]] = {}
    for record in records:
        by_language.setdefault(str(record["build_language"]), []).append(record["joern"])
    return [_session(language, rows) for language, rows in sorted(by_language.items())]


# ---- whether the labelled function's guard is a decorator (design.md, Amendment 11) ----

DECORATOR_RULE = (
    "the decorators written above the labelled function at the vulnerable head and at the fixing revision, read with "
    "the parser that gives the Joern producer its decorator lines (asked_subject._decorators_above); the guard is a "
    "decorator when the fix adds, removes or changes a decorator of the function, and it is not when the fix leaves "
    "them as they are"
)


def _show(clone: Path, revision: str, path: str) -> str:
    return _git(clone, "show", f"{revision}:{path}")


def _decorators(path: str, text: str, language: str, span: source.FunctionRange) -> list[str] | None:
    """The decorator lines written above the function of `span`, or None when the parser does not place it."""
    node = next(
        (
            node
            for node in parse_function_nodes(path, text, language)
            if (node.start_point[0] + 1, node.end_point[0] + 1) == (span.start, span.end)
        ),
        None,
    )
    if node is None:
        return None
    first = _decorators_above(node)
    if first is None:
        return []
    return [line.strip() for line in text.splitlines()[first - 1 : span.start - 1] if line.strip()]


def _named(path: str, text: str, language: str, name: str) -> list[source.FunctionRange]:
    return [span for span in source.ranges(path, text, language) if span.kind == "function" and span.name == name]


def _function_decorators(clone: Path, change: Mapping[str, Any], language: str) -> tuple[list[str] | None, list[str] | None]:
    """The labelled function's decorators at the head (the span holding its labelled lines) and at the fix (the
    function of that name in the same place among its namesakes)."""
    path, name = str(change["path"]), str(change["function"])
    start, end = change["function_lines"]
    head_text, fix_text = _show(clone, str(change["head"]), path), _show(clone, str(change["base"]), path)
    at_head, at_fix = _named(path, head_text, language, name), _named(path, fix_text, language, name)
    held = [index for index, span in enumerate(at_head) if span.start <= end and start <= span.end]
    if not held:
        return None, None
    index = held[0]
    head = _decorators(path, head_text, language, at_head[index])
    if len(at_fix) == len(at_head):
        return head, _decorators(path, fix_text, language, at_fix[index])
    return head, None


def decorator_decision(clone: Path, change: Mapping[str, Any]) -> dict[str, Any]:
    """Whether the labelled function's guard is a decorator: "yes", "no", or "to be read" with why (DECORATOR_RULE)."""
    language = source.canonical_language(LANGUAGE_BY_EXTENSION.get(Path(str(change["path"])).suffix.lower(), "unknown"))
    decision: dict[str, Any] = {"how": DECORATOR_RULE}
    try:
        head, fix = _function_decorators(clone, change, language)
    except Exception as error:  # noqa: BLE001  (this side reading must not end a run of hours; it says why instead)
        return {**decision, "guard_is_decorator": "to be read", "why": f"{type(error).__name__}: {error}"[:200]}
    decision.update(decorators_at_head=head, decorators_at_fix=fix)
    if head is None or fix is None:
        where = "head" if head is None else "fixing revision"
        return {**decision, "guard_is_decorator": "to be read", "why": f"the parser does not place the labelled function at the {where}"}
    return {**decision, "guard_is_decorator": "yes" if head != fix else "no"}


# ---- one change ----

_NOT_CARRIED = "image_digest_not_carried"


def carrying_image(rows: Sequence[Mapping[str, Any]], image: str) -> list[Mapping[str, Any]]:
    """The rows as E0 reads them: a Joern result that does not carry the image's digest is failed, with the digest it
    carries as its reason (design.md, requirement 2.6: E0 refuses such a result). Other rows are read as they are."""
    judged: list[Mapping[str, Any]] = []
    for row in rows:
        carried = row.get("provenance.joern.image_digest")
        if row.get("provenance.joern.ok") is True and not (isinstance(carried, str) and carried.strip().removeprefix("sha256:") == image):
            row = {**row, "provenance.joern.ok": False, "provenance.joern.reason": f"{_NOT_CARRIED}: {carried or 'none'}"}
        judged.append(row)
    return judged


def _labelled(rows: Sequence[Mapping[str, Any]], failure: str | None, family: str) -> dict[str, Any]:
    """Per producer, the state of the labelled function's annotation, and whether a row of it covers the function for
    the change's family (`annotation_state.covers`, the only coverage rule E0 reads)."""
    if failure is not None:
        unmeasured = AnnotationState("failed", "the change was not measured", failure)
        return {producer: {**asdict(unmeasured), "covered": False} for producer in PRODUCERS}
    labelled = [row for row in rows if row.get("label") == 1]
    return {
        producer: {**asdict(labelled_state(rows, producer)), "covered": any(covers(row, producer, family) for row in labelled)}
        for producer in PRODUCERS
    }


def _times(entry: Mapping[str, Any], checkout_seconds: float, compute_seconds: float) -> dict[str, float]:
    """The change's parts, which overlap (the rows' time holds the trace's and the engine's); its wall time is apart."""
    runs = entry["sessions"]
    return {
        "checkout_seconds": round(checkout_seconds, 3),
        "compute_seconds": round(compute_seconds, 3),
        "trace_seconds": round(sum(float(row["trace"].get("runtime_seconds") or 0.0) for row in entry["rows"]), 3),
        "joern_startup_seconds": round(sum(session["startup_seconds"] for session in runs), 3),
        "joern_query_seconds": round(sum(session["query_seconds"] for session in runs), 3),
    }


def measure_change(
    change: Mapping[str, Any], clone: Path, producers: tuple[Producer, ...], image: str
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check the change out, compute its rows, and return E0's entry for it with the rows themselves.

    The states are read from the rows as E0 judges them (`carrying_image`, against the image stamp's digest `image`);
    the rows returned, written and digested are the rows as computed. A change that cannot be measured (the checkout
    refused, a producer's walk raised) is said in the entry, never raised: the run goes on, and the example counts as
    failed with that failure as its reason.
    """
    keys = ("case_id", "repo", "kind", "family", "language", "base", "head")
    entry: dict[str, Any] = {key: change.get(key) for key in keys if change.get(key) is not None}
    rows: list[dict[str, Any]] = []
    started = time.perf_counter()
    checkout_seconds = compute_seconds = 0.0
    try:
        with checkout(clone, str(change["head"])) as root:
            checkout_seconds = time.perf_counter() - started
            rows = compute_rows(root, change, producers)
            FeatureTable(rows)  # the schema holds before anything is reported from it
            compute_seconds = time.perf_counter() - started - checkout_seconds
            entry["rows"] = [row_record(root, row) for row in carrying_image(rows, image)]
    except Exception as error:  # a change that cannot be measured is reported, and the run goes on
        entry["failure"] = f"{type(error).__name__}: {error}"[:300]
        entry["rows"] = []
    entry["sessions"] = sessions(entry["rows"])
    entry["times"] = _times(entry, checkout_seconds, compute_seconds)
    if change.get("kind") == "vulnerability":
        entry["labelled"] = _labelled(carrying_image(rows, image), entry.get("failure"), str(change.get("family")))
        entry["covering_operations"] = e0_operations.covering(carrying_image(rows, image), str(change.get("family")))
        if change.get("family") == "access_control":
            entry["decorators"] = decorator_decision(clone, change)
    entry["annotation_digest"] = annotation_digest(rows)
    entry["times"]["wall_seconds"] = round(time.perf_counter() - started, 3)
    return entry, rows

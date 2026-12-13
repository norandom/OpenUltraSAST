"""The cache through the memory store: Joern rows and model answers (design.md, "Cache"; Requirement 2.8, 5.7).

The `joern` producer with its cache (`joern_producer`) and the package's `JOERN`, which has no store. The key of a
row, and why the cache is off for a row, are `cache_key`.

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
names (Amendment 2). Either is stored only from clean engine work with complete positive input and graph
proof: every invocation the row stands on (the revision's start-up and the row's own questions) came back
"ok", over a graph of nonzero source bytes that the frontend dropped no file from. Any other
failure, and any row over work that was not clean, is computed again on every run. Without a content
digest in `OUSAST_ENGINE_IMAGE_DIGEST` (unset, a tag, anything not a sha256) nothing is read or stored:
a default would let two images share entries. An entry that is neither a result nor a listed failure
of its key (not JSON, another kind, other key parts, no outcome, a failure statement as a result, a
failure off the list, a failed run) is a miss stated as "unreadable" and logged with its blob name;
`put_blob` never rewrites a present blob, so it stays until a person removes it. Model answers are
keyed by `runner.input_digest`, the sample index and the model version
(`answer_key`, `put_answer`, `get_answer`, in `responses/`); there an unreadable entry raises, since a
miss would buy the same paid call on every run.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ...memory import MemoryStore, MemoryStoreError
from ..producers import Change, Context, Producer
from . import shared
from .cache_key import _cache_slot, _CacheSlot, _canonical, _sha256
from .engine_row import _engine_row
from .engine_session import _row_session

# The producer's logger, under the name it had before the split (the package's).
log = logging.getLogger(__name__.rpartition(".")[0])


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


_BASE_ENGINE_RECORD = ("bytes_read", "image_digest", "joern_version", "exit_status", "startup_seconds", "query_seconds")
_EVIDENCE_RECORD = ("input_proof_path", "input_proof_bytes", "graph_bytes", "questions_started", "questions_answered")
_ENGINE_RECORD = (*_BASE_ENGINE_RECORD, *_EVIDENCE_RECORD)
_ENGINE_IDENTITY_RECORD = ("image_digest", "joern_version", "producer_version", "census_contract_version")
_KEY_ONLY_IDENTITY_RECORD = ("producer_version", "census_contract_version")


_REQUEST_DIGEST = re.compile(r"[0-9a-f]{64}")


class CacheEntryUnreadable(MemoryStoreError):
    """An entry under a cache key that is not a readable entry of that kind and key: never taken as a result."""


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
    return (flows == shared.JOERN_CAUSES[0] or (_is_texts(flows) and bool(flows))) and _is_texts(dominance)


def _validate_engine_identity(record: Mapping[str, object], key: Mapping[str, object], where: str) -> None:
    for name in _ENGINE_IDENTITY_RECORD:
        value = record.get(name)
        valid = (
            (value is None or isinstance(value, str) and bool(value)) if name == "joern_version" else isinstance(value, str) and bool(value)
        )
        canonical = value.rpartition("@")[2].removeprefix("sha256:") if name == "image_digest" and isinstance(value, str) else value
        if not valid or canonical != key.get(name):
            raise CacheEntryUnreadable(f"{where} records a different {name}")


def _validate_engine_evidence(record: Mapping[str, object], where: str) -> None:
    path = record.get("input_proof_path")
    source_bytes = record.get("bytes_read")
    proof_bytes, graph_bytes = record.get("input_proof_bytes"), record.get("graph_bytes")
    started, answered = record.get("questions_started"), record.get("questions_answered")
    if not isinstance(path, str) or not path:
        raise CacheEntryUnreadable(f"{where} records no input proof path")
    if (
        type(proof_bytes) is not int
        or proof_bytes <= 0
        or type(graph_bytes) is not int
        or graph_bytes <= 0
        or type(source_bytes) is not int
        or source_bytes < proof_bytes
    ):
        raise CacheEntryUnreadable(f"{where} records no positive input proof and graph bytes")
    if type(started) is not int or started < 0 or type(answered) is not int or not 0 <= answered <= started:
        raise CacheEntryUnreadable(f"{where} records invalid engine question counts")


def _validate_current_engine_record(entry: Mapping[str, Any], record: Mapping[str, object], where: str) -> None:
    expected = {*_ENGINE_RECORD, *_ENGINE_IDENTITY_RECORD}
    if set(record) != expected:
        raise CacheEntryUnreadable(f"{where} holds an incomplete engine record")
    key = entry.get("key")
    if not isinstance(key, Mapping):
        raise CacheEntryUnreadable(f"{where} holds no cache identity")
    _validate_engine_identity(record, key, where)
    _validate_engine_evidence(record, where)


def _stored(entry: Mapping[str, Any], where: str) -> tuple[dict[str, object], str | None]:
    """The two columns of a stored entry and its reason (None for a result), or CacheEntryUnreadable.

    Every entry records the engine run that made it, exited 0 over positive input and graph proof, with
    identity equal to its key. A result (`outcome` "result") has no reason and holds what an ok row carries. A failure (`outcome`
    "failure") names a reason of `JOERN_STORED_FAILURES` and holds that reason's cause statement in both
    columns. Anything else -- a failure statement held as a result, a failure off the list, a reason
    beside a result, no outcome -- is unreadable, never a result and never a failure.
    """
    columns, engine = entry.get("columns"), entry.get("engine")
    if not isinstance(columns, Mapping) or set(columns) != set(shared.JOERN_COLUMNS):
        raise CacheEntryUnreadable(f"{where} holds no flows and dominance columns")
    record = engine if isinstance(engine, Mapping) else {}
    exit_status, bytes_read = record.get("exit_status"), record.get("bytes_read")
    if not (type(exit_status) is int and exit_status == 0 and type(bytes_read) is int and bytes_read > 0):
        raise CacheEntryUnreadable(f"{where} records no clean engine run")
    _validate_current_engine_record(entry, record, where)
    kept = {"flows": columns["flows"], "dominance": columns["dominance"]}
    outcome, reason = entry.get("outcome"), entry.get("reason")
    if outcome == "result" and reason is None and _is_result(columns):
        return kept, None
    listed = isinstance(reason, str) and reason in JOERN_STORED_FAILURES
    if outcome == "failure" and listed and kept["flows"] == kept["dominance"] == shared._cause_statement(str(reason)):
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
        "provenance.joern.version": shared.JOERN_VERSION,
        "provenance.joern.bytes_read": len(ctx.read(path).encode("utf-8")),
        "provenance.joern.image_digest": (os.environ.get(shared.JOERN_IMAGE_ENV) or "").strip() or None,
        "provenance.joern.joern_version": parts.get("joern_version"),
        "provenance.joern.exit_status": None,
        "provenance.joern.startup_seconds": 0.0,
        "provenance.joern.query_seconds": 0.0,
        "provenance.joern.input_proof_path": None,
        "provenance.joern.input_proof_bytes": 0,
        "provenance.joern.graph_bytes": 0,
        "provenance.joern.questions_started": 0,
        "provenance.joern.questions_answered": 0,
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


def _outcome_count(ctx: Context, path: str) -> int:
    """How many engine outcomes the row's own session's meter holds before this row: where the row's own invocations
    start (none while no row of its build language started the session)."""
    session = _row_session(ctx, path)
    return len(session.meter.outcomes) if session is not None else 0


def _clean_work(ctx: Context, path: str, since: int) -> bool:
    """Did every engine invocation the row stands on come back "ok", over a whole graph?

    The row stands on its own session's start-up (build, overlays, census: a build retried after a failed
    attempt is not clean) and on its own questions, the invocations from `since` on; another row's
    timeout is not this row's, and another language's session is not this row's. A graph the frontend
    dropped a file from (`CpgResult.unparsed`) is not whole, and the drop can be intermittent
    (`cpg/backend.py`, `_unparsed_files`): the backend's own graph cache refuses to seal such a graph, and
    neither a result nor a failure over one is stored. Nonzero source bytes are the entry's own check
    (`_stored`), made before anything is stored.
    """
    session = _row_session(ctx, path)
    if session is None or session.result is None or session.result.unparsed:
        return False
    outcomes = session.meter.outcomes
    return all(outcome == "ok" for outcome in (*outcomes[: session.startup_outcomes], *outcomes[since:]))


def _work_degradation(ctx: Context, path: str, since: int) -> str | None:
    """The incomplete graph or recovered invocation an apparent answer stands on, if either exists."""
    session = _row_session(ctx, path)
    if session is None or session.result is None:
        return None
    if session.result.unparsed:
        count = len(session.result.unparsed)
        return f"{shared._GRAPH_INCOMPLETE}: frontend dropped {count} source file{'s' if count != 1 else ''}"
    outcomes = session.meter.outcomes
    scoped = (("startup", outcomes[: session.startup_outcomes]), ("question", outcomes[since:]))
    for scope, calls in scoped:
        failed = next((outcome for outcome in calls if outcome != "ok"), None)
        if failed is not None:
            return f"{shared._ENGINE_RECOVERED}: {scope} invocation {failed} was recovered"
    return None


def _fail_degraded(row: dict[str, object], reason: str) -> None:
    """Replace an apparent result over degraded work with the closed failure statement, preserving its instrument."""
    statement = shared._cause_statement(reason)
    row.update(
        {
            "feature.joern.flows": statement,
            "feature.joern.dominance": statement,
            "provenance.joern.ok": False,
            "provenance.joern.reason": reason,
        }
    )


def _keep(slot: _CacheSlot, row: Mapping[str, object], clean: bool) -> None:
    """Store an engine-made row under its key: a result or a listed failure, made by clean engine work (`clean`).

    The entry is checked as a later read checks it (`_stored`), so a failure off the list, or a row from
    a run that did not exit 0 over nonzero bytes, is never stored.
    """
    key = slot.key
    if slot.state != "miss" or key is None:
        return
    engine_record = {name: row.get(f"provenance.joern.{name}") for name in _ENGINE_RECORD}
    engine_record.update({name: key.parts.get(name) for name in _KEY_ONLY_IDENTITY_RECORD})
    entry = {
        "key": key.parts,
        "outcome": "result" if row.get("provenance.joern.ok") is True else "failure",
        "reason": row.get("provenance.joern.reason"),
        "columns": {name: row[f"feature.joern.{name}"] for name in shared.JOERN_COLUMNS},
        "engine": engine_record,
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
    columns = tuple(f"feature.joern.{name}" for name in shared.JOERN_COLUMNS)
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
        "provenance.joern.input_proof_path",
        "provenance.joern.input_proof_bytes",
        "provenance.joern.graph_bytes",
        "provenance.joern.questions_started",
        "provenance.joern.questions_answered",
        "provenance.joern.cache",
        "provenance.joern.cache_key",
    )

    def guarded(root: Path, change: Change, path: str, line: int, ctx: Context) -> dict[str, object]:
        slot = _cache_slot(store, root, path, line, ctx)
        row = _cached_row(slot, path, ctx)
        if row is None:
            since = _outcome_count(ctx, path)
            row = _engine_row(root, change, path, line, ctx)
            clean = _clean_work(ctx, path, since)
            degradation = None if clean else _work_degradation(ctx, path, since)
            if row.get("provenance.joern.ok") is True and degradation is not None:
                _fail_degraded(row, degradation)
            _keep(slot, row, clean)
        row["provenance.joern.cache"] = slot.state
        row["provenance.joern.cache_key"] = slot.key.name if slot.key is not None else None
        return row

    return Producer("joern", shared.JOERN_VERSION, columns + provenance, guarded)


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

"""Validated current and legacy E0 measurement records for the E0 comparator."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt.annotations.cache import JOERN_CACHE_STATES  # type: ignore[import-untyped]

RECORD_NAME = "e0-record.json"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@+$:-]{0,199}")
_LANGUAGE = re.compile(r"[a-z][a-z0-9_+-]{0,31}")
_CURRENT_SESSION_FIELDS = (
    "input_proof_path",
    "input_proof_bytes",
    "source_bytes",
    "graph_bytes",
    "questions_started",
    "questions_answered",
)
_CURRENT_SESSION_INSTRUMENT = (
    "rows",
    "answered_from_store",
    "startup_seconds",
    "query_seconds",
    "exit_statuses",
    "causes",
    *_CURRENT_SESSION_FIELDS,
)


class CannotCompare(ValueError):
    """The record cannot be read or compared under the supported measurement contract."""


def _malformed(file: Path, location: str, expected: str) -> CannotCompare:
    return CannotCompare(f"cannot read an E0 record at {file}: {location} must be {expected}")


def _object(value: object, file: Path, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _malformed(file, location, "an object")
    return value


def _array(value: object, file: Path, location: str) -> list[Any]:
    if not isinstance(value, list):
        raise _malformed(file, location, "an array")
    return value


def _string(value: object, file: Path, location: str) -> str:
    if not isinstance(value, str):
        raise _malformed(file, location, "a string")
    return value


def _bounded_text(value: object, file: Path, location: str, maximum: int) -> str:
    found = _string(value, file, location)
    if not found or len(found) > maximum or not found.isprintable():
        raise _malformed(file, location, f"a non-empty single-line string of at most {maximum} characters")
    return found


def _digest(value: object, file: Path, location: str) -> str:
    found = _string(value, file, location)
    if _DIGEST.fullmatch(found) is None:
        raise _malformed(file, location, "a 64-character lowercase hexadecimal digest")
    return found


def _nullable_digest(value: object, file: Path, location: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _malformed(file, location, "a string or null")
    return _digest(value, file, location)


def _identifier(value: object, file: Path, location: str) -> str:
    found = _string(value, file, location)
    if _IDENTIFIER.fullmatch(found) is None:
        raise _malformed(file, location, "an identifier of at most 200 safe characters")
    return found


def _language(value: object, file: Path, location: str) -> str:
    found = _string(value, file, location)
    if _LANGUAGE.fullmatch(found) is None:
        raise _malformed(file, location, "a lowercase language identifier of at most 32 safe characters")
    return found


def _nullable_text(value: object, file: Path, location: str, maximum: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _malformed(file, location, "a string or null")
    return _bounded_text(value, file, location, maximum)


def _integer(value: object, file: Path, location: str) -> int:
    if type(value) is not int:
        raise _malformed(file, location, "an integer")
    return value


def _count(value: object, file: Path, location: str) -> int:
    found = _integer(value, file, location)
    if found < 0:
        raise _malformed(file, location, "a non-negative integer")
    return found


def _boolean(value: object, file: Path, location: str) -> bool:
    if not isinstance(value, bool):
        raise _malformed(file, location, "a boolean")
    return value


def _optional_digest(found: Mapping[str, Any], name: str, file: Path, location: str, *, nullable: bool = False) -> None:
    if name not in found:
        return
    validator = _nullable_digest if nullable else _digest
    validator(found[name], file, f"{location}.{name}")


def _counts(value: object, file: Path, location: str) -> None:
    found = _object(value, file, location)
    for name in found:
        _bounded_text(name, file, f"{location} keys", 300)
    if any(type(count) is not int or count < 0 for count in found.values()):
        raise _malformed(file, f"{location} values", "non-negative integers")


def _required(found: Mapping[str, Any], names: tuple[str, ...], file: Path, location: str) -> None:
    missing = [name for name in names if name not in found]
    if missing:
        raise CannotCompare(f"cannot read an E0 record at {file}: {location} holds no {', '.join(missing)}")


def _seconds(value: object, file: Path, location: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise _malformed(file, location, "a non-negative finite number")
    return float(value)


def _validate_current_session(session: Mapping[str, Any], file: Path, location: str) -> None:
    _required(session, _CURRENT_SESSION_INSTRUMENT, file, location)
    rows = _count(session["rows"], file, f"{location}.rows")
    stored = _count(session["answered_from_store"], file, f"{location}.answered_from_store")
    if stored > rows:
        raise _malformed(file, location, "no more stored answers than rows")
    _seconds(session["startup_seconds"], file, f"{location}.startup_seconds")
    _seconds(session["query_seconds"], file, f"{location}.query_seconds")
    for index, status in enumerate(_array(session["exit_statuses"], file, f"{location}.exit_statuses")):
        _integer(status, file, f"{location}.exit_statuses[{index}]")
    _counts(session["causes"], file, f"{location}.causes")
    path = session["input_proof_path"]
    if path is not None:
        _bounded_text(path, file, f"{location}.input_proof_path", 4096)
    counts = {name: _count(session[name], file, f"{location}.{name}") for name in _CURRENT_SESSION_FIELDS[1:]}
    if counts["questions_answered"] > counts["questions_started"]:
        raise _malformed(file, location, "a session whose answered questions do not exceed started questions")
    if (path is None) != (counts["input_proof_bytes"] == 0):
        raise _malformed(file, location, "a proof path paired with its input bytes")
    if counts["source_bytes"] < counts["input_proof_bytes"]:
        raise _malformed(file, location, "source bytes no smaller than the input proof")
    if counts["input_proof_bytes"] > 0 and counts["graph_bytes"] == 0:
        raise _malformed(file, location, "positive graph bytes with positive input proof")


def _validate_session(value: object, file: Path, location: str, *, summary: bool, current: bool = False) -> None:
    session = _object(value, file, location)
    names = ("case_id", "build_language", "cause") if summary else ("build_language", "started")
    _required(session, names, file, location)
    _language(session["build_language"], file, f"{location}.build_language")
    if summary:
        _bounded_text(session["case_id"], file, f"{location}.case_id", 220)
        _bounded_text(session["cause"], file, f"{location}.cause", 300)
        return
    _boolean(session["started"], file, f"{location}.started")
    if current:
        _validate_current_session(session, file, location)
    if "causes" in session:
        _counts(session["causes"], file, f"{location}.causes")


def _validate_sessions(value: object, file: Path, location: str, *, summary: bool, current: bool = False) -> None:
    for index, session in enumerate(_array(value, file, location)):
        _validate_session(session, file, f"{location}[{index}]", summary=summary, current=current)


def _validate_row(value: object, file: Path, location: str) -> None:
    row = _object(value, file, location)
    _required(row, ("path", "line", "trace", "joern"), file, location)
    _bounded_text(row["path"], file, f"{location}.path", 4096)
    _integer(row["line"], file, f"{location}.line")
    trace = _object(row["trace"], file, f"{location}.trace")
    joern = _object(row["joern"], file, f"{location}.joern")
    _optional_digest(trace, "annotation_digest", file, f"{location}.trace")
    _optional_digest(joern, "annotation_digest", file, f"{location}.joern")
    _required(joern, ("ok", "cache", "cache_key"), file, f"{location}.joern")
    _boolean(joern["ok"], file, f"{location}.joern.ok")
    cache = _string(joern["cache"], file, f"{location}.joern.cache")
    if cache not in JOERN_CACHE_STATES:
        raise _malformed(file, f"{location}.joern.cache", "a recognised cache state")
    _nullable_digest(joern["cache_key"], file, f"{location}.joern.cache_key")
    for name in ("reason", "statement"):
        if name in joern:
            _nullable_text(joern[name], file, f"{location}.joern.{name}", 1000)


def _validate_fix_check(value: object, file: Path, location: str, *, needs_sessions: bool, current: bool = False) -> None:
    check = _object(value, file, location)
    _optional_digest(check, "annotation_digest", file, location, nullable=True)
    if check.get("rows") is not None:
        for index, row in enumerate(_array(check["rows"], file, f"{location}.rows")):
            _validate_row(row, file, f"{location}.rows[{index}]")
    if current:
        _required(check, ("sessions",), file, location)
    elif needs_sessions and "sessions" not in check:
        return
    if "sessions" in check:
        _validate_sessions(check["sessions"], file, f"{location}.sessions", summary=False, current=current)


def _validate_unit(value: object, file: Path, location: str, *, needs_sessions: bool, current: bool = False) -> None:
    unit = _object(value, file, location)
    _required(unit, ("case_id", "rows"), file, location)
    _identifier(unit["case_id"], file, f"{location}.case_id")
    _optional_digest(unit, "annotation_digest", file, location)
    for index, row in enumerate(_array(unit["rows"], file, f"{location}.rows")):
        _validate_row(row, file, f"{location}.rows[{index}]")
    if needs_sessions or current:
        _required(unit, ("sessions",), file, location)
    if "sessions" in unit:
        _validate_sessions(unit["sessions"], file, f"{location}.sessions", summary=False, current=current)
    if unit.get("fix_check") is not None:
        _validate_fix_check(unit["fix_check"], file, f"{location}.fix_check", needs_sessions=needs_sessions, current=current)


def _validate_record(record: Mapping[str, Any], file: Path) -> None:
    current = False
    if "census_contract_version" in record:
        version = _string(record["census_contract_version"], file, "census_contract_version")
        if version != CENSUS_CONTRACT_VERSION:
            raise _malformed(file, "census_contract_version", f"the supported version {CENSUS_CONTRACT_VERSION}")
        current = True
    book = _object(record["book"], file, "book")
    _required(book, ("digest",), file, "book")
    _digest(book["digest"], file, "book.digest")
    if "image" in record:
        image = _object(record["image"], file, "image")
        _optional_digest(image, "stamp_digest", file, "image")
        _optional_digest(image, "code_digest", file, "image")
    summary = _object(record["summary"], file, "summary")
    _optional_digest(summary, "annotation_digest", file, "summary")
    has_session_summary = "engine_sessions" in summary
    if has_session_summary:
        sessions = _object(summary["engine_sessions"], file, "summary.engine_sessions")
        _required(sessions, ("started", "by_cause", "sessions"), file, "summary.engine_sessions")
        _count(sessions["started"], file, "summary.engine_sessions.started")
        _counts(sessions["by_cause"], file, "summary.engine_sessions.by_cause")
        _validate_sessions(sessions["sessions"], file, "summary.engine_sessions.sessions", summary=True)
    for index, unit in enumerate(_array(record["changes"], file, "changes")):
        _validate_unit(unit, file, f"changes[{index}]", needs_sessions=not has_session_summary, current=current)
    processes = _object(record["engine_processes"], file, "engine_processes")
    _required(processes, ("total",), file, "engine_processes")
    _count(processes["total"], file, "engine_processes.total")


def load(path: Path) -> dict[str, Any]:
    """An E0 record from its file or run directory; raises CannotCompare when invalid."""
    path = Path(path)
    file = path / RECORD_NAME if path.is_dir() else path
    try:
        read = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CannotCompare(f"cannot read an E0 record at {file}: {error}") from error
    record: dict[str, Any] = read if isinstance(read, dict) else {}
    missing = [name for name in ("book", "changes", "summary", "engine_processes") if name not in record]
    if missing:
        raise CannotCompare(f"cannot read an E0 record at {file}: it holds no {', '.join(missing)}")
    _validate_record(record, file)
    return record

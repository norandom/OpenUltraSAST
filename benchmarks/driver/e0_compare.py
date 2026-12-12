"""Two E0 runs compared: requirement 5.7 read for answered rows under design.md, Amendments 18 and 19 (tasks.md 4.4 (d)).

    python -m benchmarks.driver.e0_compare RUN1 RUN2

RUN1 and RUN2 are E0 records (`e0-record.json`) or the `--out` directories that hold them, the first run and the second
run on the same store. Since no failed engine build or query is stored (Amendment 18), a second run rebuilds the
sessions of failed rows; what it must give again without starting the engine is every answered row. Trace rows are
recomputed each run and never served from a store, so for them equal bytes is the whole test. The rows of the
fixing-revision checks (`e0_fix`, Amendment 19) are compared like any other, under "<case> (fixing revision)". The row
rules are `e0_compare_rows`'s. So this prints:

* whether the book, the engine digest and the code digest of the two runs are equal;
* the annotation digest of the run (over the changes at their heads): equal, different only through N rebuilt rows,
  or different for another reason, which it names;
* the annotation digest of each change and of each fixing-revision check: equal, different only through rebuilt
  rows, or different;
* the rows of run 2 served from the store, of all its rows, heads and fixing-revision checks apart;
* the engine sessions run 2 started ("rebuilt"), each by its change, its build language and the recorded cause of its
  rows, and its engine processes;
* each answered row of run 1 (a Joern row whose producer succeeded: an answer or the engine's empty answer) that run 2
  did not serve from the store, or served with other bytes (the row's annotation digest, `e0_change.row_digest`);
* each row that failed in run 1 and was rebuilt in run 2 with another outcome, by name with both outcomes: such a
  failure depends on the machine (memory, time), so it is listed and counted, and does not fail the comparison;
* each row in both runs whose trace annotation has other bytes in run 2;
* the verdict, with how many rows were rebuilt with another outcome.

Exit status:

* 0 -- run 2 gives every answered annotation of run 1 byte for byte: every answered row of run 1 served from the store
  with equal bytes, every row in both runs with equal trace bytes, every change's and check's digest equal or
  different only through rebuilt rows, and the run's digest likewise.
* 1 -- it does not, or a record holds no annotation digest per row (a record written before task 4.4 (d) cannot show
  equal bytes).
* 2 (`CANNOT_COMPARE`) -- the two runs cannot be compared: a record cannot be read, the two runs are of two books
  (requirement 1.7: no comparison across two book digests), or of two engines (another engine digest, or none). A
  plain refusal line goes to standard error and nothing else is printed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.driver import e0_compare_rows as compared
from benchmarks.driver.e0_report import by_cause_text, engine_sessions
from openultrasast.hunt.annotations.cache import JOERN_CACHE_STATES  # type: ignore[import-untyped]

RECORD_NAME = "e0-record.json"
HOLDS, DOES_NOT_HOLD, CANNOT_COMPARE = 0, 1, 2
Record = Mapping[str, Any]
_DIGEST = re.compile(r"[0-9a-f]{64}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@+$:-]{0,199}")
_LANGUAGE = re.compile(r"[a-z][a-z0-9_+-]{0,31}")


class CannotCompare(ValueError):
    """The two runs cannot be compared: a record cannot be read, or they are of two books or two engines."""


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


def _validate_session(value: object, file: Path, location: str, *, summary: bool) -> None:
    session = _object(value, file, location)
    names = ("case_id", "build_language", "cause") if summary else ("build_language", "started")
    _required(session, names, file, location)
    _language(session["build_language"], file, f"{location}.build_language")
    if summary:
        _bounded_text(session["case_id"], file, f"{location}.case_id", 220)
        _bounded_text(session["cause"], file, f"{location}.cause", 300)
        return
    _boolean(session["started"], file, f"{location}.started")
    if "causes" in session:
        _counts(session["causes"], file, f"{location}.causes")


def _validate_sessions(value: object, file: Path, location: str, *, summary: bool) -> None:
    for index, session in enumerate(_array(value, file, location)):
        _validate_session(session, file, f"{location}[{index}]", summary=summary)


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


def _validate_unit(value: object, file: Path, location: str, *, needs_sessions: bool) -> None:
    unit = _object(value, file, location)
    _required(unit, ("case_id", "rows"), file, location)
    _identifier(unit["case_id"], file, f"{location}.case_id")
    _optional_digest(unit, "annotation_digest", file, location)
    for index, row in enumerate(_array(unit["rows"], file, f"{location}.rows")):
        _validate_row(row, file, f"{location}.rows[{index}]")
    if needs_sessions:
        _required(unit, ("sessions",), file, location)
    if "sessions" in unit:
        _validate_sessions(unit["sessions"], file, f"{location}.sessions", summary=False)
    if unit.get("fix_check") is not None:
        _validate_fix_check(unit["fix_check"], file, f"{location}.fix_check", needs_sessions=needs_sessions)


def _validate_fix_check(value: object, file: Path, location: str, *, needs_sessions: bool) -> None:
    check = _object(value, file, location)
    _optional_digest(check, "annotation_digest", file, location, nullable=True)
    if check.get("rows") is not None:
        for index, row in enumerate(_array(check["rows"], file, f"{location}.rows")):
            _validate_row(row, file, f"{location}.rows[{index}]")
    if needs_sessions and "sessions" not in check:
        return
    if "sessions" in check:
        _validate_sessions(check["sessions"], file, f"{location}.sessions", summary=False)


def _validate_record(record: Mapping[str, Any], file: Path) -> None:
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
        sessions = summary["engine_sessions"]
        session_summary = _object(sessions, file, "summary.engine_sessions")
        _required(session_summary, ("started", "by_cause", "sessions"), file, "summary.engine_sessions")
        _count(session_summary["started"], file, "summary.engine_sessions.started")
        _counts(session_summary["by_cause"], file, "summary.engine_sessions.by_cause")
        _validate_sessions(session_summary["sessions"], file, "summary.engine_sessions.sessions", summary=True)
    changes = _array(record["changes"], file, "changes")
    for index, unit in enumerate(changes):
        _validate_unit(unit, file, f"changes[{index}]", needs_sessions=not has_session_summary)
    processes = _object(record["engine_processes"], file, "engine_processes")
    _required(processes, ("total",), file, "engine_processes")
    _count(processes["total"], file, "engine_processes.total")


def load(path: Path) -> dict[str, Any]:
    """An E0 record from its file or from the run's out directory; CannotCompare when it cannot be read."""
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


def _book(record: Record) -> object:
    return (record.get("book") or {}).get("digest")


def _engine(record: Record) -> object:
    return (record.get("image") or {}).get("stamp_digest")


def comparable(first: Record, second: Record) -> None:
    """Refuse two runs of two books or of two engines (requirements 1.7 and 5.7): their rows answer other questions."""
    for name, read in (("books", _book), ("engines", _engine)):
        one, two = read(first), read(second)
        if not one or not two or one != two:
            raise CannotCompare(f"cannot compare: the two runs are of two {name}; compare one book on one engine")


def _equal(first: object, second: object) -> str:
    return "equal" if first == second else f"differs ({first} and {second})"


def _header(first: Record, second: Record, run: str) -> list[str]:
    def image(record: Record, name: str) -> object:
        return record.get("image", {}).get(name)

    digests = f"({first['summary'].get('annotation_digest')} and {second['summary'].get('annotation_digest')})"
    return [
        f"book: {_equal(_book(first), _book(second))}",
        f"engine digest: {_equal(_engine(first), _engine(second))}",
        f"code digest: {_equal(image(first, 'code_digest'), image(second, 'code_digest'))}",
        f"annotation digest of the run: {run}" + ("" if run == "equal" else f" {digests}"),
    ]


def _changes(found: Mapping[str, tuple[str, bool]]) -> list[str]:
    return [f"  {name}: annotation digest {status}" for name, (status, _) in found.items()]


def _second_run(second: Record) -> list[str]:
    def served(rows: Mapping[compared.RowKey, Mapping[str, Any]]) -> str:
        return f"{sum(1 for row in rows.values() if row['joern'].get('cache') == 'hit')} of {len(rows)}"

    sessions = second["summary"].get("engine_sessions") or engine_sessions(second["changes"])
    rebuilt = [
        f"  rebuilt: {session['case_id']}, build language {session['build_language']}, cause {session['cause']}"
        for session in sessions.get("sessions", [])
    ]
    return [
        f"rows served from the store in run 2: {served(compared.rows(second, fix=False))}",
        f"rows of the fixing-revision checks served from the store in run 2: {served(compared.rows(second, fix=True))}",
        f"engine sessions rebuilt in run 2: {by_cause_text(sessions)}",
        *rebuilt,
        f"engine processes started in run 2: {second['engine_processes']['total']}",
    ]


def _verdict(
    answered: list[str], rebuilt: int, traces: list[str], found: Mapping[str, tuple[str, bool]], run: tuple[str, bool]
) -> tuple[list[str], int]:
    served = "every answered row of run 1 was served from the store in run 2"
    traced = "every trace annotation of run 1 is equal in run 2"
    units = "every change's and fixing-revision check's annotation digest is equal or differs only through rebuilt rows"
    beyond = [name for name, (_, holds) in found.items() if not holds]
    digest = "the annotation digest of the run"
    lines = [
        f"{served} with equal bytes" if not answered else f"NOT {served} ({len(answered)} lines above)",
        traced if not traces else f"NOT {traced} ({len(traces)} lines above)",
        units if not beyond else f"NOT {units} ({', '.join(beyond)})",
        f"rows that failed in run 1 and were rebuilt in run 2 with another outcome: {rebuilt}" + (" (listed above)" if rebuilt else ""),
        f"{digest} is equal in the two runs"
        if run[0] == "equal"
        else f"{digest} {run[0].replace('differs', 'differs between the two runs', 1)}",
    ]
    if answered or traces or beyond or not run[1]:
        return [*lines, "verdict: run 2 does NOT give the annotations of run 1 byte for byte"], DOES_NOT_HOLD
    if rebuilt:
        said = f"{compared.count(rebuilt, 'row')} that failed in run 1 {'was' if rebuilt == 1 else 'were'} rebuilt with another outcome"
        return [*lines, f"verdict: run 2 gives the answered annotations of run 1 byte for byte; {said}"], HOLDS
    return [*lines, "verdict: run 2 gives the annotations of run 1 byte for byte"], HOLDS


def compare(first: Record, second: Record) -> tuple[list[str], int]:
    """The comparison's lines and its exit status (module docstring); CannotCompare for two books or two engines."""
    comparable(first, second)
    undigested = [
        f"run {number} holds no annotation digest per row (a record from before task 4.4 (d)): equal bytes cannot be shown"
        for number, record in ((1, first), (2, second))
        if compared.undigested(record)
    ]
    if undigested:
        lines = [*_header(first, second, "not read"), *_second_run(second), *undigested]
        return [*lines, "verdict: run 2 does NOT give the annotations of run 1 byte for byte"], DOES_NOT_HOLD
    rebuilt = compared.rebuilt_rows(first, second)
    found = compared.statuses(first, second)
    heads = compared.units(first)
    run = compared.run_status(first, second, found, sum(1 for key in rebuilt if key[0] in heads and not heads[key[0]]["fix"]))
    answered, problems = compared.answered_rows(first, second)
    traces = list(compared.trace_rows(first, second).values())
    lines = [*_header(first, second, run[0]), "per change:", *_changes(found), *_second_run(second)]
    lines += [f"answered rows of run 1: {answered}", *problems, *rebuilt.values(), *traces]
    verdict, status = _verdict(problems, len(rebuilt), traces, found, run)
    return lines + verdict, status


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("first", type=Path, metavar="RUN1", help="the first run's record, or its --out directory")
    parser.add_argument("second", type=Path, metavar="RUN2", help="the second run's record, or its --out directory")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        lines, status = compare(load(args.first), load(args.second))
    except CannotCompare as error:
        print(f"E0 compare: {error}", file=sys.stderr)
        return CANNOT_COMPARE
    print("\n".join(lines))
    return status


if __name__ == "__main__":
    sys.exit(main())

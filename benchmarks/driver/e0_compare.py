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
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.driver import e0_compare_rows as compared
from benchmarks.driver.e0_report import by_cause_text, engine_sessions

RECORD_NAME = "e0-record.json"
HOLDS, DOES_NOT_HOLD, CANNOT_COMPARE = 0, 1, 2
Record = Mapping[str, Any]


class CannotCompare(ValueError):
    """The two runs cannot be compared: a record cannot be read, or they are of two books or two engines."""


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
            raise CannotCompare(f"cannot compare: the two runs are of two {name} ({one} and {two}); compare one book on one engine")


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

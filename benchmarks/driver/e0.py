"""E0, the delivery check of the dspy driver (design.md "E0"; requirements 5.1 to 5.7, 8.5; tasks.md 4.1).

    OUSAST_BOOK_REPOS=DIR OUSAST_ENGINE_IMAGE_DIGEST=STAMP \\
        python -m benchmarks.driver.e0 [MANIFEST] --store DIR --out DIR [--root ROOT] [--image-stamp PATH]

Both producers -- the prover's trace and Joern's results -- over every change of the frozen book (MANIFEST, by default
benchmarks/driver/book/book.toml), with the Joern cache in the file store at --store (`.env` and `OUSAST_MEMORY` are
never read). No program is built and no model is called. Before the first checkout the run refuses:

* an API key in the environment: DEEPSEEK_API_KEY, OPENROUTER_API_KEY, or any variable whose name holds API_KEY, with
  a value (requirement 8.5); an empty one, as docker-compose passes them, is removed and counts as unset;
* a run outside the stamped image, or one whose OUSAST_ENGINE_IMAGE_DIGEST does not name the image stamp's engine
  digest (design.md, Amendments 8 and 17; `python -m benchmarks.driver.image_stamp show` prints the digest to assert),
  or whose package and driver no longer digest to the stamp's code digest, or run from outside them;
* a set PYTHONPATH, and an engine found outside the stamped roots: `joern`, `joern-parse` or a frontend the backend
  starts for the book's languages (ENGINE_PROGRAMS), found on PATH as the backend finds them, the java Joern's launchers
  start (from JAVA_HOME, else PATH), or JAVA_HOME itself, each resolved through its links (`image_stamp.verify_engine`);
* a reserved-repository guard with one of its sources absent or unreadable under ROOT (GUARD_SOURCES, what
  `hunt/contamination.report_repositories` reads), or one that read no identity (its sources are not in the image and
  are mounted for the run: a guard that reads nothing refuses nothing), and a repository of a reserved population
  (requirement 8.2);
* a book that is not frozen, or whose bytes are not the frozen ones (requirement 1.7);
* a clone or a revision of the book missing under OUSAST_BOOK_REPOS (the layout `python -m openultrasast.hunt.book
  fetch` writes).

Each change is checked out as a fresh worktree of its clone under TMPDIR (so the clones must be writable), its rows are
computed and written to OUT/rows/<case>.jsonl, and its entry is kept. OUT/e0-record.json and OUT/e0-report.md hold:
per family and language the vulnerable examples whose annotation covers the labelled function, the causes for the rest
by recorded reason, whether each access-control example's guard is a decorator, the ordinary examples with an
annotation, the operation each covering annotation names (Amendment 18), the readiness of each family, beside path
coverage the ordinary changes that received a flow and, per covered path example, whether its fixing revision still
receives one (Amendment 19, `e0_fix`: the same change measured at the book's fixing revision, its rows under
OUT/fix-rows/<case>.jsonl, a side reading that changes no coverage, no exit status and no change's digest), producer times
with start-up once per engine session, every row's bytes read, exit status and annotation digest, the cache states and
the rows not stored, the book's digest, the image stamp's engine digest (the Joern cache key's) and code digest (not in
the key), the engine sessions the run started with the recorded cause of their rows, and the engine processes it
started. `python -m benchmarks.driver.e0_compare RUN1 RUN2` reads two records: requirement 5.7 for answered rows.

Exit status: 0 when every change was measured; 2 when the run was refused before the first checkout (nothing written);
3 (NOT_MEASURED_EXIT) when the run went through but at least one change could not be measured (its checkout refused, a
producer's walk raised). With 3 the record and report are written, the readiness of every family with such a change
reads "not measured" with the count, and no number of the run is to be read as a measurement. A crash exits 1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.driver import e0_change, e0_fix, e0_markdown, e0_report, image_stamp
from openultrasast.cpg.backend import _FRONTENDS
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt import book
from openultrasast.hunt.contamination import report_repositories
from openultrasast.hunt.producers import with_joern_cache
from openultrasast.hunt.table import FeatureTable
from openultrasast.memory import FileStore

KEY_NAMES = ("DEEPSEEK_API_KEY", "OPENROUTER_API_KEY")
_KEY_NAME = re.compile("api_key", re.IGNORECASE)
_FILE_NAME = re.compile(r"[^\w.-]")
NOT_MEASURED_EXIT = e0_report.NOT_MEASURED_EXIT
# The programs the backend finds on PATH for the book: Joern's launchers and the frontend of each language it builds
# directly or retries through (`cpg/backend.py`, `_FRONTENDS`, looked up with `shutil.which`).
ENGINE_PROGRAMS = ("joern", "joern-parse", *sorted({_FRONTENDS[language] for language in book.LANGUAGES}))
# What the reserved-repository guard reads under its root (`hunt/contamination.report_repositories`), each of which
# must be there: a missing source contributes nothing to the guard, so its absence would pass unseen.
GUARD_SOURCES = (
    "benchmarks/valid/pilot/pool-valid.toml",
    "benchmarks/measurements/*/accepted_repos.json",
    "benchmarks/measurements/*/NOTES.md",
)


class Refused(RuntimeError):
    """E0 does not start: the message says what to change."""


def check_keys(environ: Mapping[str, str]) -> dict[str, list[str]]:
    """Refuse a run with an API key set; name the keys checked and the empty ones that count as unset."""
    names = sorted({*KEY_NAMES, *(name for name in environ if _KEY_NAME.search(name))})
    present = [name for name in names if (environ.get(name) or "").strip()]
    if present:
        raise Refused(f"{', '.join(present)} set: E0 makes no model call and runs with every API key unset (requirement 8.5)")
    return {"checked": names, "set": [], "removed_empty": [name for name in names if name in environ]}


def guard_sources(root: Path) -> dict[str, int]:
    """How many files of each of the guard's sources lie under `root`; refuse when one is absent or not readable."""
    found = {}
    for pattern in GUARD_SOURCES:
        files = sorted(Path(root).glob(pattern))
        if not files:
            raise Refused(f"the reserved-repository guard's source {pattern} is absent under {root}: mount it read-only")
        unreadable = [str(path) for path in files if not (path.is_file() and os.access(path, os.R_OK))]
        if unreadable:
            raise Refused(f"the reserved-repository guard cannot read its sources under {root}: {', '.join(unreadable)}")
        found[pattern] = len(files)
    return found


def guard_identities(root: Path) -> dict[str, Any]:
    """How many reserved repository identities the guard reads under `root`, and from how many files of each source;
    a guard with a source absent, or that reads no identity, refuses the run.

    The image leaves the guard's module (benchmarks/unseen) and its sources out; the run mounts them read-only.
    """
    try:
        count = len(report_repositories(root))
    except (OSError, ValueError) as error:
        raise Refused(f"the reserved-repository guard cannot read its sources under {root}: {error}") from error
    except ImportError as error:
        raise Refused(
            f"the reserved-repository guard cannot run ({error}): mount benchmarks/unseen, benchmarks/valid and "
            f"benchmarks/measurements of a checkout read-only under {root}"
        ) from error
    sources = guard_sources(root)
    if count == 0:
        raise Refused(
            f"the reserved-repository guard read no identity under {root}: its sources (the pilot pool, the measurement "
            "reports) are not there, and a guard that reads nothing refuses nothing"
        )
    return {"reserved_identities_read": count, "sources": sources}


def frozen_book(manifest: Path, root: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The book's changes, checked and guarded by the book's own loader, and its freeze record, whose digest it must carry."""
    try:
        changes = book.load_book(manifest, root)
        record = book.freeze_record_path(manifest)
        if not record.is_file():
            raise Refused(f"the book at {manifest} is not frozen: there is no {record.name} beside it")
        freeze = json.loads(record.read_text(encoding="utf-8"))
        book.refuse_mixed_series(manifest, str(freeze.get("freeze_digest") or ""))
    except (OSError, ValueError) as error:  # the book's own checks raise ValueError; each one refuses the run
        raise Refused(str(error)) from error
    return changes, freeze


def clone_path(repos: Path, repo: str) -> Path:
    """Where the book's fetch puts the clone of `repo` (`openultrasast.hunt.book.fetch`): its id, slashes as `__`."""
    return Path(repos) / repo.replace("/", "__")


def clones(changes: Sequence[Mapping[str, Any]], repos: Path | None) -> dict[str, Path]:
    """Each repository's clone under `repos`, as the book's fetch lays them out, holding both revisions of its changes."""
    if repos is None:
        raise Refused(f"{book.FETCH_ENV} must name the directory of the book's clones (`python -m openultrasast.hunt.book fetch`)")
    found = {str(change["repo"]): clone_path(repos, str(change["repo"])) for change in changes}
    for repo, clone in sorted(found.items()):
        if not (clone / ".git").is_dir():
            raise Refused(f"no clone of {repo} at {clone}")
        revisions = {str(change[key]) for change in changes if change["repo"] == repo for key in ("base", "head")}
        missing = sorted(revision for revision in revisions if not book.revision_present(clone, revision))
        if missing:
            raise Refused(f"revisions missing from the clone of {repo}: {', '.join(missing)}")
    return found


def running_code() -> list[Path]:
    """The files of the code this run executes: the installed package and the driver's benchmarks. In the image both lie
    under stamped roots; a source tree put first on the path does not."""
    import benchmarks.driver
    import openultrasast

    return [Path(str(openultrasast.__file__)), Path(str(benchmarks.driver.__file__))]


def _progress(entry: Mapping[str, Any]) -> str:
    labelled = entry.get("labelled")
    states = f", trace {labelled['trace']['state']}, joern {labelled['joern']['state']}" if labelled else ""
    failure = f", not measured: {entry['failure']}" if "failure" in entry else ""
    # The change's wall seconds: its parts overlap (the rows' time holds the trace's and the engine's), so no sum.
    return f"{entry['case_id']}: {len(entry['rows'])} rows{states}{failure}, {entry['times']['wall_seconds']:.1f} s"


def _measure(
    changes: Sequence[Mapping[str, Any]], clone_by_repo: Mapping[str, Path], store: Path, out: Path, image: str
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Every change in the book's order, its rows written as it is done, and for a covered path example the check of
    its fixing revision (`e0_fix`); and every process the run started, by program."""
    producers = with_joern_cache(FileStore(store))
    (out / "rows").mkdir(parents=True, exist_ok=True)
    entries = []
    with e0_change.counting_processes() as counted:
        for change in changes:
            clone, name = clone_by_repo[str(change["repo"])], f"{_FILE_NAME.sub('_', str(change['case_id']))}.jsonl"
            entry, rows = e0_change.measure_change(change, clone, producers, image)
            FeatureTable(rows).write_jsonl(out / "rows" / name)
            entries.append(entry)
            print(_progress(entry), flush=True)
            if e0_fix.applies(entry):
                entry["fix_check"], fix_rows = e0_fix.check(change, clone, producers, image)
                (out / "fix-rows").mkdir(exist_ok=True)
                FeatureTable(fix_rows).write_jsonl(out / "fix-rows" / name)
                print(e0_fix.progress(entry), flush=True)
    return entries, dict(sorted(counted.items()))


def run(
    manifest: Path, *, root: Path, repos: Path | None, store: Path, out: Path, stamp_path: Path = image_stamp.STAMP_PATH
) -> dict[str, Any]:
    """Refuse or run E0 (module docstring); write the record and the report under `out` and return the record."""
    started = time.perf_counter()
    keys = check_keys(os.environ)
    for name in keys["removed_empty"]:
        os.environ.pop(name, None)  # an empty key is no key; the run goes on with it unset, as requirement 8.5 says
    stamp = image_stamp.check_image(stamp_path, os.environ)
    image_stamp.verify_running(stamp, running_code())
    engine_paths = image_stamp.verify_engine(stamp, ENGINE_PROGRAMS, os.environ)
    guard = guard_identities(root)
    changes, freeze = frozen_book(manifest, root)
    clone_by_repo = clones(changes, repos)
    entries, counted = _measure(changes, clone_by_repo, store, out, str(stamp["digest"]))
    engine = e0_change.engine_processes(counted)
    kinds = [str(change["kind"]) for change in changes]
    record: dict[str, Any] = {
        "experiment": "E0",
        "spec": "dspy-driver, tasks.md 4.1",
        "book": {
            "manifest": manifest.name,
            "digest": book.book_digest(manifest),
            "frozen_at": freeze.get("frozen_at"),
            "changes": len(changes),
            "vulnerable": kinds.count("vulnerability"),
            "ordinary": kinds.count("ordinary"),
        },
        "guard": guard,
        "image": {
            "stamp_digest": stamp["digest"],
            **{name: stamp[name] for name in ("content", "files", "bytes", "build", "roots")},
            "engine": engine_paths,
            "code_digest": stamp["code_digest"],
            "code": stamp["code"],
        },
        "api_keys": keys,
        "store": str(store),
        "engine_processes": {"total": sum(engine.values()), "by_program": engine, "all": sum(counted.values()), "all_by_program": counted},
        "wall_seconds": round(time.perf_counter() - started, 3),
        "changes": entries,
    }
    record["census_contract_version"] = CENSUS_CONTRACT_VERSION
    record["summary"] = e0_report.summarise(entries)
    record["exit_status"] = e0_report.exit_status(entries)
    (out / "e0-record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "e0-report.md").write_text(e0_markdown.markdown(record), encoding="utf-8")
    return record


def _root_above(manifest: Path) -> Path:
    try:
        return book._project_root(manifest)
    except ValueError as error:
        raise Refused(str(error)) from error


def _readiness_lines(record: Mapping[str, Any]) -> list[str]:
    return [e0_report.readiness_line(family, found) for family, found in record["summary"]["readiness"].items()]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("manifest", type=Path, nargs="?", default=Path("benchmarks/driver/book/book.toml"))
    parser.add_argument("--store", type=Path, required=True, help="the file store of the Joern cache (kept between runs)")
    parser.add_argument("--out", type=Path, required=True, help="where the record, the report and the rows are written")
    parser.add_argument(
        "--root", type=Path, default=None, help="project root of the reserved-repository guard (default: above the manifest)"
    )
    parser.add_argument("--image-stamp", type=Path, default=image_stamp.STAMP_PATH, help="the image stamp the image carries")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        check_keys(os.environ)  # before anything else, the root above the manifest included
        root = args.root if args.root is not None else _root_above(args.manifest)
        repos = os.environ.get(book.FETCH_ENV)
        record = run(
            args.manifest, root=root, repos=Path(repos) if repos else None, store=args.store, out=args.out, stamp_path=args.image_stamp
        )
    except (Refused, image_stamp.StampRefused) as error:  # only the checks before the first checkout refuse
        print(f"E0 refused: {error}", file=sys.stderr)
        return 2
    for line in _readiness_lines(record):
        print(line)
    print(f"ordinary changes that received a flow: {e0_report.ordinary_flow_text(record['summary']['ordinary'])}")
    print(f"engine processes started: {record['engine_processes']['total']}; annotation digest {record['summary']['annotation_digest']}")
    print(f"engine sessions started: {e0_report.by_cause_text(record['summary']['engine_sessions'])}")
    print(f"the record is {args.out / 'e0-record.json'}, the report {args.out / 'e0-report.md'}")
    if record["exit_status"] != 0:
        unmeasured = record["summary"]["unmeasured_changes"]
        print(f"E0 not measured: {len(unmeasured)} changes not measured ({', '.join(unmeasured)})", file=sys.stderr)
    return int(record["exit_status"])


if __name__ == "__main__":
    sys.exit(main())

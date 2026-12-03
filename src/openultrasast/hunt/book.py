"""The driver's example book: load it, check it, refuse reserved repositories, fetch its clones.

    OUSAST_BOOK_REPOS=/path/to/clones python -m openultrasast.hunt.book fetch [MANIFEST] [--root ROOT]
    python -m openultrasast.hunt.book freeze [MANIFEST] [--root ROOT] [--date DATE] --approval LINE

MANIFEST defaults to benchmarks/driver/book/book.toml under the working directory. The target
directory of fetch comes from the OUSAST_BOOK_REPOS environment variable; freeze needs no
variable. Both commands read nothing outside this repository: the manifest is their sole input,
and the reserved-repository check reads the guard's own sources (the pilot pool and the
measurement reports) under the project root.

The manifest uses the shape `ousast-hunt run` already reads: `[[repository]]` rows with an id, a
repository, a url and a changes array. A change's base is the fixing revision and its head the
vulnerable revision the driver is asked about, the fix replayed backwards, exactly as the pool
manifests do. A repository row also carries ai_sign, whether the repository shows a sign of being
AI-written.

Freezing (requirement 1.6) flips a draft status to frozen, digests the canonical file -- the
sha256 of its exact bytes -- and writes the dated record `freeze-<stem>.json` beside it, keeping
every earlier digest as history with the newest last. A record whose digest does not match the
current book names another series, and comparing results across the two is refused (1.7).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .contamination import report_repositories

KINDS = ("vulnerability", "ordinary")
FAMILIES = ("access_control", "path")
LANGUAGES = ("python", "typescript")
VULNERABLE_PER_FAMILY = 5
MIN_VULNERABLE_PER_LANGUAGE = 3
FETCH_ENV = "OUSAST_BOOK_REPOS"
_ROW_KEYS = ("id", "repository", "url", "ai_sign")
_CHANGE_KEYS = ("kind", "case_id", "base", "head")
_VULNERABILITY_KEYS = ("family", "path", "function", "function_lines", "files", "label_source", "language")


def _identity_tools() -> tuple[re.Pattern[str], Callable[[str], str]]:
    """The benchmark's URL pattern and name normaliser, imported late so the package imports without the benchmarks tree."""
    from benchmarks.unseen.eligibility import URL, normalize

    return URL, normalize


def _identities(row: Mapping[str, Any]) -> set[str]:
    """Every repository identity a row carries: its id and repository name, and its url when the url names one."""
    _, normalize = _identity_tools()
    names = {normalize(str(row["id"])), normalize(str(row["repository"]))}
    with contextlib.suppress(ValueError):
        # A local clone address is not a repository identity; the row's id and repository carry it.
        names.add(normalize(str(row["url"])))
    return names


def population_of(name: str, root: Path) -> str:
    """Name the population that reserved `name`, reading the guard's own sources under root.

    Attribution only: the refusal decision is the guard's (contamination.report_repositories),
    never this function's. Answers "pilot" for the held-out pilot pool, "measurement <name>" for a
    benchmark report, and "reserved (source not named)" when the guard's sources have grown past
    what is read here.
    """
    URL, normalize = _identity_tools()
    root = Path(root)
    pilot = root / "benchmarks/valid/pilot/pool-valid.toml"
    if pilot.exists():
        for entry in tomllib.loads(pilot.read_text(encoding="utf-8")).get("repository", []):
            if any(normalize(entry[key]) == name for key in ("id", "repository", "url") if key in entry):
                return "pilot"
    measurements = root / "benchmarks/measurements"
    for path in sorted(measurements.glob("*/accepted_repos.json")):
        if name in {normalize(entry) for entry in json.loads(path.read_text(encoding="utf-8"))}:
            return f"measurement {path.parent.name}"
    for path in sorted(measurements.glob("*/NOTES.md")):
        if name in {normalize(match[1].rstrip(".")) for match in URL.finditer(path.read_text(encoding="utf-8"))}:
            return f"measurement {path.parent.name}"
    return "reserved (source not named)"


def _refuse_reserved(rows: Sequence[Mapping[str, Any]], root: Path) -> None:
    """Refuse the book when the guard names one of its repositories (requirement 1.5)."""
    root = Path(root)
    reserved = report_repositories(root)
    for row in rows:
        for name in sorted(_identities(row)):
            if name in reserved:
                raise ValueError(f"refusing book repository {row['id']} (as {name}): named by the {population_of(name, root)} population")


def _text(change: Mapping[str, Any], key: str, case_id: str) -> str:
    value = change.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{case_id}: {key} must be a nonempty string")
    return value


def _span(change: Mapping[str, Any], key: str, case_id: str) -> tuple[int, int]:
    value = change.get(key)
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not all(isinstance(part, int) and not isinstance(part, bool) for part in value)
        or value[0] < 1
        or value[0] > value[1]
    ):
        raise ValueError(f"{case_id}: {key} must be two ordered line numbers")
    return value[0], value[1]


def _check_change(change: Mapping[str, Any], repo: str) -> dict[str, Any]:
    if not isinstance(change, dict):
        raise ValueError(f"{repo}: every change must be a table")
    case_id = _text(change, "case_id", f"{repo} change")
    for key in _CHANGE_KEYS:
        _text(change, key, case_id)
    if change["kind"] not in KINDS:
        raise ValueError(f"{case_id}: kind must be one of {', '.join(KINDS)}")
    if change["kind"] != "vulnerability":
        return dict(change)
    for key in _VULNERABILITY_KEYS:
        if key not in change:
            raise ValueError(f"{case_id}: {key} is required for a vulnerability")
    if change["family"] not in FAMILIES:
        raise ValueError(f"{case_id}: family must be one of {', '.join(FAMILIES)}")
    if change["language"] not in LANGUAGES:
        raise ValueError(f"{case_id}: language must be one of {', '.join(LANGUAGES)}")
    _text(change, "path", case_id)
    _text(change, "function", case_id)
    _text(change, "label_source", case_id)
    _span(change, "function_lines", case_id)
    files = change["files"]
    if not isinstance(files, list) or not files:
        raise ValueError(f"{case_id}: files must be a nonempty array of path and head_lines")
    primary = False
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError(f"{case_id}: every file must be a table of path and head_lines")
        _text(entry, "path", case_id)
        head_lines = entry.get("head_lines")
        if not isinstance(head_lines, list) or not head_lines:
            raise ValueError(f"{case_id}: head_lines must be a nonempty array of line spans")
        for span in head_lines:
            if not isinstance(span, list):
                raise ValueError(f"{case_id}: head_lines must hold line spans")
            _span({"head_lines": span}, "head_lines", case_id)
        if entry["path"] == change["path"] and list(change["function_lines"]) in [list(span) for span in head_lines]:
            primary = True
    if not primary:
        raise ValueError(f"{case_id}: files must carry the labelled path and line span")
    return dict(change)


def _check_composition(changes: Sequence[Mapping[str, Any]]) -> None:
    families = {family: 0 for family in FAMILIES}
    languages = {language: 0 for language in LANGUAGES}
    for change in changes:
        if change["kind"] != "vulnerability":
            continue
        families[change["family"]] += 1
        languages[change["language"]] += 1
    for family, count in families.items():
        if count != VULNERABLE_PER_FAMILY:
            raise ValueError(f"the book holds {count} {family} changes, not {VULNERABLE_PER_FAMILY}")
    for language, count in languages.items():
        if count < MIN_VULNERABLE_PER_LANGUAGE:
            raise ValueError(f"the book holds only {count} vulnerable {language} changes, fewer than {MIN_VULNERABLE_PER_LANGUAGE}")


def load_book(path: Path, root: Path) -> list[dict[str, Any]]:
    """Parse the book's manifest, check it, refuse reserved repositories, return pool-shaped changes.

    Every returned change is the manifest's change table widened with its repository's id, url and
    ai sign, the shape the runner's manifests give their changes. Raises ValueError on any check.
    """
    path = Path(path)
    rows = tomllib.loads(path.read_text(encoding="utf-8")).get("repository")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{path}: the book needs at least one [[repository]] row")
    changes: list[dict[str, Any]] = []
    seen_cases: set[str] = set()
    seen_pairs: set[tuple[str, str, str, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{path}: every [[repository]] row must be a table")
        for key in _ROW_KEYS:
            _text(row, key, f"{path} repository row")
        if not isinstance(row["changes"], list) or not row["changes"]:
            raise ValueError(f"{row['id']}: changes must be a nonempty array")
        for change in row["changes"]:
            widened = _check_change(change, str(row["id"]))
            case_id = str(widened["case_id"])
            if case_id in seen_cases:
                raise ValueError(f"{case_id}: case_id appears twice in the book")
            seen_cases.add(case_id)
            pair = (str(row["id"]), str(widened["kind"]), str(widened["base"]), str(widened["head"]))
            if pair in seen_pairs:
                raise ValueError(f"{case_id}: base and head repeat an earlier change of {row['id']}")
            seen_pairs.add(pair)
            widened.update(repo=str(row["id"]), repository_url=str(row["url"]), ai_sign=str(row["ai_sign"]))
            changes.append(widened)
    _refuse_reserved(rows, Path(root))
    _check_composition(changes)
    return changes


def _git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], capture_output=True, text=True, check=False)


def revision_present(root: Path, revision: str) -> bool:
    """True when the clone at root holds the revision as a commit."""
    return _git(["-C", str(root), "cat-file", "-e", f"{revision}^{{commit}}"]).returncode == 0


def directory_size(path: Path) -> int:
    """Bytes on disk under path; links are counted as links and unreadable entries are skipped."""
    total = 0
    for current, _directories, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(current, name)).st_size
            except OSError:
                continue
    return total


def fetch(manifest: Path, target: Path, root: Path) -> dict[str, Any]:
    """Clone every repository of the book into target and verify both revisions of every change.

    The book is loaded and its repositories checked against the guard before the first clone. A
    repository already cloned (a .git directory under the target) is not cloned again but still
    verified. Prints one line per repository and the total size on disk; returns the same report.
    """
    changes = load_book(Path(manifest), Path(root))
    target = Path(target)
    target.mkdir(parents=True, exist_ok=True)
    sites: dict[str, dict[str, Any]] = {}
    for change in changes:
        site = sites.setdefault(
            str(change["repo"]),
            {"url": change["repository_url"], "destination": target / str(change["repo"]).replace("/", "__"), "changes": []},
        )
        site["changes"].append(change)
    report: dict[str, Any] = {"repositories": {}, "changes": len(changes)}
    for repo, site in sorted(sites.items()):
        destination = site["destination"]
        if not (destination / ".git").is_dir():
            if destination.exists():
                raise FileExistsError(f"{repo}: {destination} exists and is not a clone")
            done = _git(["clone", "--quiet", str(site["url"]), str(destination)])
            if done.returncode != 0:
                raise ValueError(f"{repo}: clone failed: {done.stderr.strip()}")
        missing = sorted(
            {
                revision
                for change in site["changes"]
                for revision in (str(change["base"]), str(change["head"]))
                if not revision_present(destination, revision)
            }
        )
        if missing:
            raise ValueError(f"{repo}: revisions missing from the clone: {', '.join(missing)}")
        size = directory_size(destination)
        report["repositories"][repo] = {"changes": len(site["changes"]), "bytes": size}
        print(f"{repo}: {len(site['changes'])} changes, both revisions present for each, {size} bytes on disk")
    total = directory_size(target)
    report["bytes"] = total
    print(f"total: {len(sites)} repositories, {len(changes)} changes, {total} bytes on disk")
    return report


def _project_root(manifest: Path) -> Path:
    """The project root above the manifest: the nearest parent holding a benchmarks directory."""
    for parent in manifest.resolve().parents:
        if (parent / "benchmarks").is_dir():
            return parent
    raise ValueError(f"no project root with a benchmarks directory above {manifest}; pass --root")


def book_digest(path: Path) -> str:
    """The sha256 of the book's exact bytes: the digest every record carries (requirement 1.6)."""
    data = Path(path).read_bytes()
    if not data:
        raise ValueError(f"{path}: the book is empty")
    return hashlib.sha256(data).hexdigest()


def refuse_mixed_series(path: Path, digest: str) -> None:
    """Refuse a digest that names another book than the one at path (requirement 1.7).

    A record carrying a different digest belongs to a series the current book is not: results
    must not be compared across the two. Raises ValueError on a mismatch or an absent digest.
    """
    if not digest:
        raise ValueError("the record carries no book digest")
    current = book_digest(path)
    if current != digest:
        raise ValueError(
            f"the book at {path} digests to {current}, not the record's {digest}: "
            "another series (requirement 1.7); results must not be compared across the two"
        )


def freeze_record_path(manifest: Path) -> Path:
    """The freeze record beside the manifest, named as the pool freezes are: freeze-<stem>.json."""
    return Path(manifest).with_name(f"freeze-{Path(manifest).stem}.json")


def freeze(manifest: Path, record: Path, root: Path, *, date: str, approval: str) -> dict[str, Any]:
    """Freeze the book: flip a draft status, digest the canonical file, write the dated record.

    The book is loaded and checked (reserved repositories refused) before anything is written.
    A ``status = "draft"`` line is flipped to frozen, and the digest is the sha256 of the
    manifest's exact bytes afterwards. The record keeps every earlier digest as history with
    the newest last and carries the current one under freeze_digest, as the pool freeze
    records do. Freezing a book whose digest is already the newest history entry changes
    nothing. Returns the record as written.
    """
    changes = load_book(Path(manifest), Path(root))
    counts = {"ordinary": 0, "vulnerability": 0}
    for change in changes:
        counts[change["kind"]] += 1
    manifest = Path(manifest)
    text = manifest.read_text(encoding="utf-8")
    if 'status = "draft"' in text:
        manifest.write_text(text.replace('status = "draft"', 'status = "frozen"', 1), encoding="utf-8")
    digest = book_digest(manifest)
    record = Path(record)
    payload: dict[str, Any] = {}
    if record.is_file():
        payload = dict(json.loads(record.read_text(encoding="utf-8")))
    history = [dict(entry) for entry in payload.get("history", [])]
    if history and history[-1].get("digest") == digest:
        return payload
    history.append({"approval": approval, "date": date, "digest": digest})
    payload = {
        "approval": approval,
        "counts": counts,
        "digest_definition": f"sha256 over the exact bytes of {manifest.name}",
        "freeze_digest": digest,
        "frozen_at": date,
        "history": history,
    }
    record.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("fetch", help="clone every repository of the book and verify its revisions")
    command.add_argument("manifest", type=Path, nargs="?", default=Path("benchmarks/driver/book/book.toml"))
    command.add_argument("--root", type=Path, default=None, help="project root for the guard (default: found above the manifest)")
    command = commands.add_parser("freeze", help="freeze the book and write its dated digest record")
    command.add_argument("manifest", type=Path, nargs="?", default=Path("benchmarks/driver/book/book.toml"))
    command.add_argument("--root", type=Path, default=None, help="project root for the guard (default: found above the manifest)")
    command.add_argument("--date", default=None, help="the freeze date as YYYY-MM-DD (default: today)")
    command.add_argument("--approval", required=True, help="the approval line the record carries")
    args = parser.parse_args(list(argv) if argv is not None else None)
    root = Path(args.root) if args.root is not None else _project_root(args.manifest)
    if args.command == "freeze":
        record = freeze_record_path(args.manifest)
        payload = freeze(args.manifest, record, root, date=args.date or datetime.date.today().isoformat(), approval=args.approval)
        print(f"the book is frozen at {payload['freeze_digest']} ({payload['frozen_at']}); the record is {record}")
        return 0
    target = os.environ.get(FETCH_ENV)
    if not target:
        print(f"{FETCH_ENV} must name the directory the clones go into", file=sys.stderr)
        return 2
    fetch(args.manifest, Path(target), root)
    return 0


if __name__ == "__main__":
    sys.exit(main())

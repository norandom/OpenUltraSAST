"""The advisory-fix pair catalog: real fixes only, read by the label builder, recorded as verified, never a repeat.

Offline. The two sides live in the pair cache (``benchmarks/pairs/advisory-fixes/materialize.py --fetch``); what is
committed is the catalog and ``verification.json``, the per-pair record of that script's check (the function is
declared on both sides, its body changed, bytes read). These tests hold the catalog to that record.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from pathlib import Path

import pytest

from openultrasast.learn.labels import DEFAULT_SOURCES, load_sources, repo_name
from openultrasast.model.taxonomy import load_families
from openultrasast.pairs import load_pair_catalog

ROOT = Path(__file__).resolve().parents[1]
PAIRS = ROOT / "benchmarks" / "pairs"
# batch 1 (2026-10-01), batches 2 (2026-10-03) and 3 (2026-10-04, functions that survive the fix): one source each,
# same rules
BATCHES = {name: PAIRS / name for name in ("advisory-fixes", "advisory-fixes-2", "advisory-fixes-3")}
SHA = re.compile(r"[0-9a-f]{40}")
PERMISSIVE_OR_COPYLEFT = re.compile(
    r"^(MIT|BSD-[23]-Clause|Apache-2\.0|ISC|Zlib|0BSD|Unlicense|MPL-[12]\.[01]"
    r"|(L|A)?GPL-[23]\.0(-only|-or-later)?|EPL-2\.0)$"
)
GITHUB = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.IGNORECASE)


def _raw(folder: Path) -> list[dict]:
    return list(tomllib.loads((folder / "catalog.toml").read_text())["pair"])


batches = pytest.mark.parametrize("source_id", sorted(BATCHES))

BOOK = ROOT / "benchmarks" / "driver" / "book" / "book.toml"


def _book_repositories_not_declared(folder: Path) -> set[str]:
    """Repositories the driver's example book names without declaring this catalog's pair as their source.

    The book (dspy-driver, frozen 2026-12-03) takes some vulnerable examples from the advisory-fix catalogs. Such a row
    is a declared slice of the pair, not a second population: its vulnerability change carries the pair's own name as
    `case_id`. Only that exact match is accepted (maintainer, 2026-12-05); a book repository that repeats a catalog
    repository under any other case id still counts as a repeat. A declared pair may never feed compilation or case
    memory of the driver, since the book measures on it.
    """
    pairs = {item["name"]: repo_name(item["repo"]) for item in _raw(folder)}
    rows = tomllib.loads(BOOK.read_text(encoding="utf-8"))["repository"]
    assert rows, "the example book was read and holds no repository"
    undeclared: set[str] = set()
    for row in rows:
        name = repo_name(row["repository"])
        cases = [change["case_id"] for change in row["changes"] if change["kind"] == "vulnerability"]
        if not cases or any(pairs.get(case) != name for case in cases):
            undeclared.add(name)
    return undeclared


@batches
def test_every_pair_is_a_real_fix_with_its_function_licence_and_advisory(source_id: str) -> None:
    folder = BATCHES[source_id]
    families = {family.id for family in load_families().families}
    for item in _raw(folder):
        name = item["name"]
        assert SHA.fullmatch(item["commit"]) and SHA.fullmatch(item["parent"]), name
        assert item["commit"] != item["parent"], f"{name}: the fix commit is its own parent"
        assert item["commit_url"] == f"https://github.com/{item['repo']}/commit/{item['commit']}", name
        assert PERMISSIVE_OR_COPYLEFT.match(item["license"]), f"{name}: licence {item['license']!r} is not an SPDX id"
        assert re.search(r"CVE-\d{4}-\d+|GHSA-", item["cve"]), f"{name}: no advisory id"
        (row,) = item["expected"]
        assert row["function"] and row["path"] == item["path"] and row["family"] in families, name
        assert item["vendored"] is False and item["slice"] == "advisory-fixes", name


@batches
def test_the_catalog_loads_as_pointer_pairs_one_repository_each(source_id: str) -> None:
    folder = BATCHES[source_id]
    cases = load_pair_catalog(folder / "catalog.toml")
    assert len(cases) == len(_raw(folder)) and all(not case.vendored for case in cases)
    repos = Counter(repo_name(case.repo) for case in cases)
    assert [repo for repo, n in repos.items() if n > 1] == [], "one pair per repository"


@batches
def test_the_label_builder_lists_the_catalog_as_a_source(source_id: str) -> None:
    sources = load_sources(DEFAULT_SOURCES)
    source = sources.get(source_id)
    assert source.kind == "pairs" and source.files == (f"benchmarks/pairs/{source_id}/catalog.toml",)
    assert all((ROOT / path).is_file() for path in source.evaluation)


@batches
def test_every_pair_was_verified_on_both_sides(source_id: str) -> None:
    folder = BATCHES[source_id]
    record = json.loads((folder / "verification.json").read_text())
    rows = {row["name"]: row for row in record["pairs"]}
    for item in _raw(folder):
        row = rows.get(item["name"])
        assert row is not None and row["ok"], f"{item['name']}: not verified ({row and row.get('reason')})"
        assert row["bytes_read"] > 0, f"{item['name']}: verified without reading anything"
    assert set(rows) == {item["name"] for item in _raw(folder)}


@batches
def test_no_pair_repeats_a_repository_the_benchmarks_already_name(source_id: str) -> None:
    """A repository group is counted once: no catalog repository appears anywhere else under benchmarks/ (files the
    label sources exclude, the reserved v3 population among them, are skipped by name and never opened)."""
    folder = BATCHES[source_id]
    excluded = load_sources(DEFAULT_SOURCES).excluded
    ours = {repo_name(item["repo"]) for item in _raw(folder)}
    elsewhere: set[str] = set(_book_repositories_not_declared(folder))
    for path in (ROOT / "benchmarks").rglob("*"):
        # The driver's example book is read by `_book_repositories_not_declared`, row by row, not as text.
        if path == BOOK:
            continue
        # A vendored dependency tree is not the benchmarks NAMING a repository as a population member: it is a
        # checked-out application's own `node_modules`, where any dependency's README or package.json mentions
        # its upstream repo. benchmarks/search/private/runs/*/checkout/ carries ~49k such files, so grepping
        # them deletes a labelled advisory pair the moment a vendored dep happens to name its repo -- corpus
        # loss masquerading as hygiene. Skip vendored trees; the leak guard is about our own populations.
        if "node_modules" in path.parts or "vendor" in path.parts:
            continue
        if not path.is_file() or folder in path.parents or path.name in excluded or path.suffix in {".pyc", ".bin", ".gz", ".jsonl"}:
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        elsewhere |= {repo_name(match) for match in GITHUB.findall(text)}
        elsewhere |= {repo_name(m) for m in re.findall(r'^\s*(?:repo|fix_repo)\s*=\s*"([^"]+)"', text, re.MULTILINE)}
    assert sorted(ours & elsewhere) == []


PERMISSIVE = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0", "Unlicense"}


@pytest.mark.parametrize(("source_id", "batch"), [("advisory-fixes-2", "2026-10-03"), ("advisory-fixes-3", "2026-10-04")])
def test_later_batches_are_permissive_and_dated_against_the_cutoff(source_id: str, batch: str) -> None:
    """Batches 2 and 3 publish permissive licences only and record each advisory's publication against the 2026-06-01
    cutoff, so memorisation can be measured on the post-cutoff pairs."""
    for item in _raw(BATCHES[source_id]):
        assert item["license"] in PERMISSIVE, item["name"]
        assert item["batch"] == batch, item["name"]
        assert item["post_cutoff"] is (item["published_at"][:10] >= "2026-06-01"), item["name"]


def test_no_repository_repeats_across_batches() -> None:
    seen: Counter[str] = Counter()
    for folder in BATCHES.values():
        seen.update({repo_name(item["repo"]) for item in _raw(folder)})
    assert [repo for repo, n in seen.items() if n > 1] == []


def test_the_book_rule_accepts_only_a_pair_named_by_its_case_id() -> None:
    """The four declared book examples are accepted for their own catalog and for no other; the rest stay named."""
    declared = {
        "advisory-fixes": {"dgtlmoon/changedetection.io", "naorsabag/openhop"},
        "advisory-fixes-2": {"langflow-ai/langflow"},
        "advisory-fixes-3": {"ulab-uiuc/tiny-scientist"},
    }
    book = {repo_name(row["repository"]) for row in tomllib.loads(BOOK.read_text(encoding="utf-8"))["repository"]}
    assert len(book) == 10
    for source_id, folder in BATCHES.items():
        assert book - _book_repositories_not_declared(folder) == declared[source_id], source_id

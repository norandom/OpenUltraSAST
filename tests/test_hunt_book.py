"""The example book: manifest checks, the reserved-repository refusal and the fetch command."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from openultrasast.hunt import book
from openultrasast.hunt.contamination import report_repositories

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_BOOK = REPO_ROOT / "benchmarks/driver/book/book.toml"

THE_TEN = (
    "triggerdotdev/trigger.dev",
    "mage-ai/mage-ai",
    "andrea9293/mcp-documentation-server",
    "HHHHHejia/openniw",
    "langflow-ai/langflow",
    "lfnovo/open-notebook",
    "hkuds/vibe-trading",
    "dgtlmoon/changedetection.io",
    "ulab-uiuc/tiny-scientist",
    "naorsabag/openhop",
)


def toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{key} = {toml_value(item)}" for key, item in sorted(value.items())) + " }"
    raise ValueError(f"unsupported fixture value: {value!r}")


def write_population(root: Path) -> Path:
    """A guard-shaped pilot population under a temporary project root."""
    pilot = root / "benchmarks/valid/pilot/pool-valid.toml"
    pilot.parent.mkdir(parents=True)
    pilot.write_text(
        '[[repository]]\nid = "Owner/Held"\nrepository = "Owner/Held.git"\nurl = "https://github.com/Owner/Held.git"\n',
        encoding="utf-8",
    )
    return pilot


def fixture_change(index: int, family: str, language: str) -> dict[str, Any]:
    path = "app.py" if language == "python" else "src.ts"
    return {
        "kind": "vulnerability",
        "case_id": f"owner-site-case-{index}",
        "base": "b" * 39 + str(index),
        "head": "c" * 39 + str(index),
        "files": [{"path": path, "head_lines": [[10 + index, 20 + index]]}],
        "path": path,
        "function": "handler",
        "function_lines": [10 + index, 20 + index],
        "family": family,
        "cwe": "CWE-22",
        "language": language,
        "method": "fix_site",
        "label_source": "GHSA-fixture",
    }


def fixture_changes() -> list[dict[str, Any]]:
    rows = [fixture_change(index, "access_control", language) for index, language in enumerate(("python",) * 3 + ("typescript",) * 2)]
    rows += [fixture_change(5 + index, "path", language) for index, language in enumerate(("python",) + ("typescript",) * 4)]
    return rows


def write_book(
    path: Path,
    changes: list[dict[str, Any]],
    *,
    repository: str = "Owner/Site",
    url: str = "https://github.com/Owner/Site.git",
    ai_sign: str = "agent trailer on the fix commit",
) -> Path:
    lines = [
        'status = "draft"',
        'pool = "book"',
        "",
        "[[repository]]",
        f"id = {toml_value(repository)}",
        f"repository = {toml_value(repository)}",
        f"url = {toml_value(url)}",
        f"ai_sign = {toml_value(ai_sign)}",
        "changes = [",
    ]
    lines += ["  { " + ", ".join(f"{key} = {toml_value(value)}" for key, value in sorted(change.items())) + " }," for change in changes]
    lines.append("]")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def local_repository(path: Path, count: int) -> list[str]:
    """A repository with `count` commits over one file; returns the commit ids, oldest first."""
    path.mkdir(parents=True)

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, text=True)

    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    revisions = []
    for index in range(count):
        (path / "app.py").write_text(f"def handler():\n    return {index}\n", encoding="utf-8")
        git("add", "app.py")
        git("commit", "-q", "-m", f"change {index}")
        done = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
        revisions.append(done.stdout.strip())
    return revisions


def fetch_changes(revisions: list[str]) -> list[dict[str, Any]]:
    """The fixture book wired to a local repository: change i has base = fix i+1 and head = vulnerable i."""
    changes = []
    for index, change in enumerate(fixture_changes()):
        row = dict(change)
        row["base"] = revisions[index + 1]
        row["head"] = revisions[index]
        changes.append(row)
    return changes


def test_the_real_book_holds_the_thirty_changes():
    changes = book.load_book(REAL_BOOK, REPO_ROOT)
    assert len(changes) == 30
    assert sorted({change["repo"] for change in changes}) == sorted(THE_TEN)
    families: dict[str, int] = {}
    languages: dict[str, int] = {}
    vulnerable: dict[str, int] = {}
    ordinary: dict[str, int] = {}
    for change in changes:
        assert change["base"] != change["head"]
        for revision in (change["base"], change["head"]):
            assert len(revision) == 40 and all(character in "0123456789abcdef" for character in revision)
        assert change["case_id"]
        assert change["ai_sign"]
        assert change["repository_url"].startswith("https://github.com/")
        if change["kind"] == "ordinary":
            # The pool-manifest shape: base is the first parent, head the commit,
            # and the touched files carry their changed spans in the head revision.
            ordinary[change["repo"]] = ordinary.get(change["repo"], 0) + 1
            assert change["method"] == "first_parent"
            assert change["files"], "an ordinary change needs the files it touches"
            for entry in change["files"]:
                assert entry["path"]
                for span in entry["head_lines"]:
                    assert 1 <= span[0] <= span[1]
            for key in ("family", "path", "function", "function_lines", "label_source", "language"):
                assert key not in change, f"an ordinary change carries no label field: {key}"
            continue
        families[change["family"]] = families.get(change["family"], 0) + 1
        languages[change["language"]] = languages.get(change["language"], 0) + 1
        vulnerable[change["repo"]] = vulnerable.get(change["repo"], 0) + 1
        assert change["label_source"]
        assert 1 <= change["function_lines"][0] <= change["function_lines"][1]
        assert change["files"][0]["path"] == change["path"]
        assert change["function_lines"] in change["files"][0]["head_lines"]
    assert families == {"access_control": 5, "path": 5}
    assert set(languages) <= {"python", "typescript"} and min(languages.values()) >= 3
    assert vulnerable == {repo: 1 for repo in THE_TEN}
    assert ordinary == {repo: 2 for repo in THE_TEN}


def test_a_reserved_repository_is_refused_before_any_clone(tmp_path):
    root = tmp_path / "project"
    write_population(root)
    assert "owner/held" in report_repositories(root)
    path = write_book(tmp_path / "book.toml", fixture_changes(), repository="Owner/Held")
    with pytest.raises(ValueError, match="owner/held.*pilot population"):
        book.load_book(path, root)


def test_a_reserved_repository_named_only_by_its_url_is_refused(tmp_path):
    root = tmp_path / "project"
    write_population(root)
    path = write_book(tmp_path / "book.toml", fixture_changes(), repository="Owner/Other", url="https://github.com/Owner/Held.git")
    with pytest.raises(ValueError, match="owner/held"):
        book.load_book(path, root)


def test_population_of_names_the_population_that_reserved_a_repository(tmp_path):
    root = tmp_path / "project"
    write_population(root)
    measurements = root / "benchmarks/measurements/2026-01-01-screen"
    measurements.mkdir(parents=True)
    (measurements / "accepted_repos.json").write_text(json.dumps(["Owner/Measured"]) + "\n", encoding="utf-8")
    assert book.population_of("owner/held", root) == "pilot"
    assert book.population_of("owner/measured", root) == "measurement 2026-01-01-screen"
    assert book.population_of("owner/unknown", root) == "reserved (source not named)"


def test_a_change_missing_a_vulnerability_field_is_refused(tmp_path):
    for key in ("family", "path", "function", "function_lines", "files", "label_source", "language"):
        changes = fixture_changes()
        del changes[0][key]
        path = write_book(tmp_path / "book.toml", changes)
        with pytest.raises(ValueError, match=key):
            book.load_book(path, tmp_path)


def test_a_field_outside_the_closed_sets_is_refused(tmp_path):
    changes = fixture_changes()
    changes[0]["family"] = "injection"
    path = write_book(tmp_path / "book.toml", changes)
    with pytest.raises(ValueError, match="family"):
        book.load_book(path, tmp_path)

    changes = fixture_changes()
    changes[0]["kind"] = "hotfix"
    path = write_book(tmp_path / "book2.toml", changes)
    with pytest.raises(ValueError, match="kind"):
        book.load_book(path, tmp_path)

    changes = fixture_changes()
    changes[0]["language"] = "go"
    path = write_book(tmp_path / "book3.toml", changes)
    with pytest.raises(ValueError, match="language"):
        book.load_book(path, tmp_path)


def test_a_reversed_or_empty_line_span_is_refused(tmp_path):
    changes = fixture_changes()
    changes[0]["function_lines"] = [20, 10]
    changes[0]["files"][0]["head_lines"] = [[20, 10]]
    path = write_book(tmp_path / "book.toml", changes)
    with pytest.raises(ValueError, match="function_lines"):
        book.load_book(path, tmp_path)

    changes = fixture_changes()
    changes[1]["function_lines"] = [10, 10]
    changes[1]["files"][0]["head_lines"] = []
    path = write_book(tmp_path / "book2.toml", changes)
    with pytest.raises(ValueError, match="head_lines"):
        book.load_book(path, tmp_path)


def test_the_composition_of_the_book_is_checked(tmp_path):
    changes = fixture_changes()
    changes[5]["family"] = "access_control"
    path = write_book(tmp_path / "book.toml", changes)
    with pytest.raises(ValueError, match="6 access_control changes"):
        book.load_book(path, tmp_path)

    changes = fixture_changes()
    for row in changes[:2]:
        row["language"] = "typescript"
    path = write_book(tmp_path / "book2.toml", changes)
    with pytest.raises(ValueError, match="only 2 vulnerable python changes"):
        book.load_book(path, tmp_path)


def test_duplicate_cases_and_missing_repository_rows_are_refused(tmp_path):
    changes = fixture_changes()
    changes[1]["case_id"] = changes[0]["case_id"]
    path = write_book(tmp_path / "book.toml", changes)
    with pytest.raises(ValueError, match="case_id"):
        book.load_book(path, tmp_path)

    path = tmp_path / "book2.toml"
    path.write_text('status = "draft"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="repository"):
        book.load_book(path, tmp_path)

    changes = fixture_changes()
    changes[2]["base"] = changes[3]["base"]
    changes[2]["head"] = changes[3]["head"]
    path = write_book(tmp_path / "book3.toml", changes)
    with pytest.raises(ValueError, match="base"):
        book.load_book(path, tmp_path)


def test_an_empty_repository_row_is_refused(tmp_path):
    changes = fixture_changes()
    path = write_book(tmp_path / "book.toml", changes, ai_sign="")
    with pytest.raises(ValueError, match="ai_sign"):
        book.load_book(path, tmp_path)


def test_an_ordinary_change_needs_no_label(tmp_path):
    changes = fixture_changes()
    changes.append({"kind": "ordinary", "case_id": "owner-site-ordinary-1", "base": "d" * 40, "head": "e" * 40})
    path = write_book(tmp_path / "book.toml", changes)
    loaded = book.load_book(path, tmp_path)
    assert loaded[-1]["kind"] == "ordinary" and loaded[-1]["repo"] == "Owner/Site"


def test_fetch_clones_each_repository_and_reports_both_revisions(tmp_path, capsys):
    revisions = local_repository(tmp_path / "remote", 11)
    path = write_book(tmp_path / "book.toml", fetch_changes(revisions), url=str(tmp_path / "remote"))
    target = tmp_path / "clones"
    report = book.fetch(path, target, tmp_path)
    entry = report["repositories"]["Owner/Site"]
    assert entry["changes"] == 10 and entry["bytes"] > 0
    assert (target / "Owner__Site" / "app.py").is_file()
    output = capsys.readouterr().out
    assert "Owner/Site: 10 changes, both revisions present for each" in output
    assert "total: 1 repositories, 10 changes" in output
    assert report["bytes"] == book.directory_size(target)


def test_fetch_refuses_a_revision_that_is_not_in_the_clone(tmp_path):
    revisions = local_repository(tmp_path / "remote", 11)
    changes = fetch_changes(revisions)
    changes[0]["head"] = "0" * 40
    path = write_book(tmp_path / "book.toml", changes, url=str(tmp_path / "remote"))
    with pytest.raises(ValueError, match="revisions missing"):
        book.fetch(path, tmp_path / "clones", tmp_path)


def test_fetch_refuses_a_reserved_repository_before_any_clone(tmp_path):
    root = tmp_path / "project"
    write_population(root)
    revisions = local_repository(tmp_path / "remote", 11)
    path = write_book(tmp_path / "book.toml", fetch_changes(revisions), repository="Owner/Held", url=str(tmp_path / "remote"))
    with pytest.raises(ValueError, match="pilot population"):
        book.fetch(path, tmp_path / "clones", root)
    assert not (tmp_path / "clones").exists()


def test_fetch_runs_again_over_an_existing_clone(tmp_path, capsys):
    revisions = local_repository(tmp_path / "remote", 11)
    path = write_book(tmp_path / "book.toml", fetch_changes(revisions), url=str(tmp_path / "remote"))
    book.fetch(path, tmp_path / "clones", tmp_path)
    (tmp_path / "clones" / "Owner__Site" / "app.py").unlink()
    book.fetch(path, tmp_path / "clones", tmp_path)
    output = capsys.readouterr().out
    assert output.count("Owner/Site: 10 changes, both revisions present for each") == 2


def test_main_refuses_to_run_without_the_environment_variable(tmp_path, monkeypatch, capsys):
    revisions = local_repository(tmp_path / "remote", 11)
    path = write_book(tmp_path / "book.toml", fetch_changes(revisions), url=str(tmp_path / "remote"))
    monkeypatch.delenv(book.FETCH_ENV, raising=False)
    assert book.main(["fetch", str(path), "--root", str(tmp_path)]) == 2
    assert book.FETCH_ENV in capsys.readouterr().err


def test_main_fetches_through_the_environment_variable(tmp_path, monkeypatch, capsys):
    revisions = local_repository(tmp_path / "remote", 11)
    path = write_book(tmp_path / "book.toml", fetch_changes(revisions), url=str(tmp_path / "remote"))
    target = tmp_path / "clones"
    monkeypatch.setenv(book.FETCH_ENV, str(target))
    assert book.main(["fetch", str(path), "--root", str(tmp_path)]) == 0
    assert (target / "Owner__Site" / "app.py").is_file()
    assert "both revisions present for each" in capsys.readouterr().out


def test_main_finds_the_project_root_above_the_manifest(tmp_path, monkeypatch):
    revisions = local_repository(tmp_path / "remote", 11)
    nested = tmp_path / "benchmarks/driver/book"
    nested.mkdir(parents=True)
    path = write_book(nested / "book.toml", fetch_changes(revisions), url=str(tmp_path / "remote"))
    monkeypatch.setenv(book.FETCH_ENV, str(tmp_path / "clones"))
    assert book.main(["fetch", str(path)]) == 0
    assert (tmp_path / "clones" / "Owner__Site" / "app.py").is_file()


def test_freeze_flips_the_status_and_records_the_digest_date_approval_and_counts(tmp_path):
    path = write_book(tmp_path / "book.toml", fixture_changes())
    record = tmp_path / "freeze-book.json"
    payload = book.freeze(path, record, tmp_path, date="2026-12-03", approval="the maintainer approved the list, 2026-12-03")
    assert 'status = "frozen"' in path.read_text(encoding="utf-8")
    assert 'status = "draft"' not in path.read_text(encoding="utf-8")
    assert payload["freeze_digest"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert payload["frozen_at"] == "2026-12-03"
    assert "approved the list" in payload["approval"]
    assert payload["counts"] == {"ordinary": 0, "vulnerability": 10}
    assert [entry["digest"] for entry in payload["history"]] == [payload["freeze_digest"]]
    assert json.loads(record.read_text(encoding="utf-8")) == payload


def test_an_edited_book_gives_a_new_digest_and_the_old_digest_is_refused(tmp_path):
    path = write_book(tmp_path / "book.toml", fixture_changes())
    record = tmp_path / "freeze-book.json"
    first = book.freeze(path, record, tmp_path, date="2026-12-03", approval="approved, 2026-12-03")
    write_book(path, fixture_changes(), ai_sign="a different sign observed")
    second = book.freeze(path, record, tmp_path, date="2026-12-04", approval="approved again, 2026-12-04")
    assert second["freeze_digest"] != first["freeze_digest"]
    assert [entry["digest"] for entry in second["history"]] == [first["freeze_digest"], second["freeze_digest"]]
    with pytest.raises(ValueError, match="another series"):
        book.refuse_mixed_series(path, first["freeze_digest"])
    book.refuse_mixed_series(path, second["freeze_digest"])
    unchanged = book.freeze(path, record, tmp_path, date="2026-12-05", approval="approved again, 2026-12-05")
    assert unchanged["freeze_digest"] == second["freeze_digest"]
    assert len(unchanged["history"]) == 2


def test_the_real_book_is_frozen_and_its_record_carries_the_digest():
    record = REAL_BOOK.with_name("freeze-book.json")
    assert record.is_file()
    payload = json.loads(record.read_text(encoding="utf-8"))
    digest = hashlib.sha256(REAL_BOOK.read_bytes()).hexdigest()
    assert payload["freeze_digest"] == digest
    assert payload["frozen_at"] == "2026-12-03"
    assert "as listed" in payload["approval"] and "2026-12-03" in payload["approval"]
    assert payload["counts"] == {"ordinary": 20, "vulnerability": 10}
    assert payload["history"] and payload["history"][-1]["digest"] == digest
    assert 'status = "frozen"' in REAL_BOOK.read_text(encoding="utf-8")
    book.refuse_mixed_series(REAL_BOOK, digest)
    with pytest.raises(ValueError, match="another series"):
        book.refuse_mixed_series(REAL_BOOK, "0" * 64)


def test_main_freezes_without_the_repositories_variable(tmp_path, monkeypatch, capsys):
    path = write_book(tmp_path / "book.toml", fixture_changes())
    monkeypatch.delenv(book.FETCH_ENV, raising=False)
    done = book.main(
        ["freeze", str(path), "--root", str(tmp_path), "--date", "2026-12-03", "--approval", "approved, 2026-12-03"]
    )
    assert done == 0
    assert (tmp_path / "freeze-book.json").is_file()
    assert "frozen" in capsys.readouterr().out

"""The image stamp (design.md, Amendment 8): written when the image is built, checked before E0 runs."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from benchmarks.driver import image_stamp
from benchmarks.driver.image_stamp import StampRefused, check_image, content_digest, main, read_stamp, write_stamp

REPO_ROOT = Path(__file__).resolve().parents[1]


def tree(tmp_path: Path) -> list[Path]:
    """Two stamped roots: an engine with an executable launcher and a link, and a package with a byte-code cache."""
    engine, package = tmp_path / "engine", tmp_path / "package"
    (engine / "lib").mkdir(parents=True)
    (engine / "lib" / "joern.jar").write_bytes(b"jar bytes")
    launcher = engine / "joern"
    launcher.write_text("#!/bin/sh\nexec java\n")
    launcher.chmod(0o755)
    (engine / "current").symlink_to("lib")
    (package / "__pycache__").mkdir(parents=True)
    (package / "module.py").write_text("VALUE = 1\n")
    (package / "__pycache__" / "module.cpython-312.pyc").write_bytes(b"cache")
    return [engine, package]


def environ_for(stamp: dict, prefix: str = "") -> dict[str, str]:
    return {"OUSAST_ENGINE_IMAGE_DIGEST": prefix + stamp["digest"]}


def test_the_stamp_digests_the_files_of_its_roots_and_records_what_it_read(tmp_path):
    roots = tree(tmp_path)
    stamp = write_stamp(tmp_path / "stamp.json", roots, {"TASK_BASE_TAG": "base-1", "TASK_BASE_DIGEST": "sha256:" + "ab" * 32})
    assert re.fullmatch(r"[0-9a-f]{64}", stamp["digest"])
    # The instrument: the stamp says how many files and bytes it read, so a stamp over nothing cannot pass.
    assert stamp["files"] == 4 and stamp["bytes"] == len(b"jar bytes") + len("#!/bin/sh\nexec java\n") + len("lib") + len("VALUE = 1\n")
    assert stamp["roots"] == [str(root) for root in roots]
    assert stamp["build"] == {"TASK_BASE_TAG": "base-1", "TASK_BASE_DIGEST": "sha256:" + "ab" * 32}
    assert read_stamp(tmp_path / "stamp.json") == stamp


@pytest.mark.parametrize(
    "edit",
    [
        lambda engine, package: (engine / "lib" / "joern.jar").write_bytes(b"other bytes"),
        lambda engine, package: (package / "added.py").write_text("x = 2\n"),
        lambda engine, package: (engine / "joern").chmod(0o644),
        lambda engine, package: ((engine / "current").unlink(), (engine / "current").symlink_to("other")),
        lambda engine, package: (package / "module.py").rename(package / "renamed.py"),
    ],
    ids=["bytes", "added", "mode", "link", "renamed"],
)
def test_any_change_of_a_stamped_file_changes_the_content_digest(tmp_path, edit):
    roots = tree(tmp_path)
    before = content_digest(roots)
    edit(*roots)
    assert content_digest(roots) != before


def test_a_byte_code_cache_written_at_run_time_does_not_change_the_content_digest(tmp_path):
    roots = tree(tmp_path)
    before = content_digest(roots)
    (roots[1] / "__pycache__" / "other.cpython-312.pyc").write_bytes(b"written when E0 imports its modules")
    (roots[1] / "stray.pyc").write_bytes(b"x")
    assert content_digest(roots) == before


def test_the_run_is_admitted_when_the_asserted_digest_names_the_stamp(tmp_path):
    roots = tree(tmp_path)
    stamp = write_stamp(tmp_path / "stamp.json", roots, {})
    assert check_image(tmp_path / "stamp.json", environ_for(stamp)) == stamp
    # Docker prints an id as `sha256:<hex>`, podman as the bare hex: either names the stamp.
    assert check_image(tmp_path / "stamp.json", environ_for(stamp, "sha256:")) == stamp


@pytest.mark.parametrize(
    ("environ", "message"),
    [
        ({}, "OUSAST_ENGINE_IMAGE_DIGEST is not set"),
        ({"OUSAST_ENGINE_IMAGE_DIGEST": "  "}, "OUSAST_ENGINE_IMAGE_DIGEST is not set"),
        ({"OUSAST_ENGINE_IMAGE_DIGEST": "openultrasast:dev"}, "names no content digest"),
        ({"OUSAST_ENGINE_IMAGE_DIGEST": "ef" * 32}, "does not match the image stamp"),
    ],
)
def test_the_run_is_refused_when_the_asserted_digest_is_not_the_stamp(tmp_path, environ, message):
    write_stamp(tmp_path / "stamp.json", tree(tmp_path), {})
    with pytest.raises(StampRefused, match=message):
        check_image(tmp_path / "stamp.json", environ)


def test_the_run_is_refused_outside_a_stamped_image(tmp_path):
    with pytest.raises(StampRefused, match="no image stamp"):
        check_image(tmp_path / "absent.json", {"OUSAST_ENGINE_IMAGE_DIGEST": "ab" * 32})


def test_the_run_is_refused_when_the_files_no_longer_digest_to_the_stamp(tmp_path):
    """A source tree mounted over the package, or a hand edit: the stamp no longer describes what runs."""
    roots = tree(tmp_path)
    stamp = write_stamp(tmp_path / "stamp.json", roots, {})
    (roots[1] / "module.py").write_text("VALUE = 2\n")
    with pytest.raises(StampRefused, match="the files under the stamped roots no longer digest to the stamp"):
        check_image(tmp_path / "stamp.json", environ_for(stamp))


def test_a_hand_edited_stamp_is_refused(tmp_path):
    roots = tree(tmp_path)
    write_stamp(tmp_path / "stamp.json", roots, {})
    data = json.loads((tmp_path / "stamp.json").read_text())
    data["build"] = {"TASK_BASE_DIGEST": "sha256:" + "00" * 32}
    (tmp_path / "stamp.json").write_text(json.dumps(data))
    with pytest.raises(StampRefused, match="does not digest to its own digest"):
        read_stamp(tmp_path / "stamp.json")
    (tmp_path / "stamp.json").write_text("not json")
    with pytest.raises(StampRefused, match="cannot be read"):
        read_stamp(tmp_path / "stamp.json")


def test_a_stamp_is_not_written_over_a_missing_root_or_no_file(tmp_path):
    with pytest.raises(StampRefused, match="does not exist"):
        write_stamp(tmp_path / "stamp.json", [tmp_path / "absent"], {})
    (tmp_path / "empty").mkdir()
    with pytest.raises(StampRefused, match="read no file"):
        write_stamp(tmp_path / "stamp.json", [tmp_path / "empty"], {})
    assert not (tmp_path / "stamp.json").exists()


def test_the_command_writes_with_the_build_arguments_and_shows_the_digest(tmp_path, monkeypatch, capsys):
    roots = tree(tmp_path)
    monkeypatch.setenv("TASK_BASE_TAG", "base-8efad0d")
    monkeypatch.setenv("TASK_BASE_DIGEST", "sha256:" + "ac" * 32)
    path = tmp_path / "out" / "stamp.json"
    assert main(["write", "--path", str(path), *(part for root in roots for part in ("--root", str(root)))]) == 0
    stamp = read_stamp(path)
    assert stamp["build"] == {"TASK_BASE_TAG": "base-8efad0d", "TASK_BASE_DIGEST": "sha256:" + "ac" * 32}
    capsys.readouterr()
    assert main(["show", "--path", str(path)]) == 0
    assert capsys.readouterr().out.strip() == stamp["digest"]
    (roots[0] / "lib" / "joern.jar").write_bytes(b"changed")
    assert main(["show", "--path", str(path)]) == 2
    assert "no longer digest to the stamp" in capsys.readouterr().err


def test_the_default_roots_are_the_engine_the_runtime_the_python_environment_and_the_driver():
    assert image_stamp.STAMP_ROOTS == ("/opt/joern-cli", "/opt/java/openjdk", "/venv", "/app/benchmarks/driver")
    assert Path("/etc/openultrasast/image-stamp.json") == image_stamp.STAMP_PATH


def test_the_dockerfile_writes_the_stamp_after_every_layer_it_digests_and_before_the_runtime_user():
    lines = [line.strip() for line in (REPO_ROOT / "Dockerfile").read_text().splitlines()]
    engine = lines.index(next(line for line in lines if line.startswith("FROM") and line.endswith("AS engine")))
    stage = lines[engine:]
    write = next(index for index, line in enumerate(stage) if "benchmarks.driver.image_stamp write" in line)
    copies = [index for index, line in enumerate(stage) if line.startswith(("COPY", "RUN")) and index != write]
    assert copies and max(copies) < write, "a layer after the stamp would change files the stamp digests"
    assert stage.index("USER ousast") > write, "the stamp is written as root, so the runtime user cannot rewrite it"
    assert "ARG TASK_BASE_DIGEST" in stage[:write] and "ARG TASK_BASE_TAG" in stage[:write]


def test_the_stamp_module_imports_nothing_but_the_standard_library():
    """It runs in the image build before anything is checked; it must not depend on the package it digests."""
    text = (REPO_ROOT / "benchmarks/driver/image_stamp.py").read_text()
    imported = set(re.findall(r"^(?:from|import) ([\w.]+)", text, flags=re.M))
    standard = {"__future__", "argparse", "hashlib", "json", "os", "re", "shutil", "stat", "sys", "collections.abc", "pathlib"}
    assert imported <= {*standard, "typing"}


def test_a_root_given_as_a_link_is_read_as_the_link(tmp_path):
    roots = tree(tmp_path)
    alias = tmp_path / "alias"
    alias.symlink_to(roots[0])
    # A root is walked where it is; a link above the files is not followed into another tree.
    assert os.path.islink(alias)
    with pytest.raises(StampRefused, match="is a link"):
        write_stamp(tmp_path / "stamp.json", [alias], {})

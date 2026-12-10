"""The image stamp (design.md, Amendments 8 and 17): written when the image is built, checked before E0 runs.

Two digests: the engine digest (the engine, the JDK, the Python environment without this project's package, the base
image the build names), which `OUSAST_ENGINE_IMAGE_DIGEST` asserts and the Joern cache key carries; and the code digest
(the installed package and the driver), checked at start and written in the record, outside the cache key.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from benchmarks.driver import image_stamp
from benchmarks.driver.image_stamp import StampRefused, check_image, content_digest, main, read_stamp, write_stamp

REPO_ROOT = Path(__file__).resolve().parents[1]

RECORD = (
    "../../../bin/ousast,sha256=x,40\n"
    "openultrasast/__init__.py,sha256=x,10\n"
    "openultrasast/__pycache__/__init__.cpython-312.pyc,,\n"
    "openultrasast-1.0.dist-info/METADATA,sha256=x,20\n"
    "openultrasast-1.0.dist-info/RECORD,,\n"
)


def tree(tmp_path: Path) -> list[Path]:
    """Two engine roots: an engine with an executable launcher and a link, and a Python environment that holds this
    project's package (its module, a byte-code cache, its dist-info and its script) beside a dependency."""
    engine, venv = tmp_path / "engine", tmp_path / "venv"
    (engine / "lib").mkdir(parents=True)
    (engine / "lib" / "joern.jar").write_bytes(b"jar bytes")
    launcher = engine / "joern"
    launcher.write_text("#!/bin/sh\nexec java\n")
    launcher.chmod(0o755)
    (engine / "current").symlink_to("lib")
    packages = venv / "lib" / "python3.12" / "site-packages"
    (packages / "dependency").mkdir(parents=True)
    (packages / "dependency" / "module.py").write_text("VALUE = 1\n")
    (packages / "openultrasast" / "__pycache__").mkdir(parents=True)
    (packages / "openultrasast" / "__init__.py").write_text("PACKAGE = 1\n")
    (packages / "openultrasast" / "__pycache__" / "__init__.cpython-312.pyc").write_bytes(b"cache")
    (packages / "openultrasast-1.0.dist-info").mkdir()
    (packages / "openultrasast-1.0.dist-info" / "METADATA").write_text("Name: openultrasast\n")
    (packages / "openultrasast-1.0.dist-info" / "RECORD").write_text(RECORD)
    (venv / "bin").mkdir()
    (venv / "bin" / "ousast").write_text("#!/venv/bin/python\nfrom openultrasast.cli import main\n")
    (venv / "bin" / "python").write_text("interpreter")
    return [engine, venv]


def driver(tmp_path: Path) -> Path:
    path = tmp_path / "driver"
    path.mkdir(exist_ok=True)
    (path / "e0.py").write_text("RUN = 1\n")
    return path


def site(roots: list[Path]) -> Path:
    return roots[1] / "lib" / "python3.12" / "site-packages"


def stamp_of(tmp_path: Path, roots: list[Path], build: dict | None = None) -> dict:
    return write_stamp(tmp_path / "stamp.json", roots, build or {}, driver=[driver(tmp_path)])


def environ_for(stamp: dict, prefix: str = "") -> dict[str, str]:
    return {"OUSAST_ENGINE_IMAGE_DIGEST": prefix + stamp["digest"]}


ENGINE_BYTES = len(b"jar bytes") + len("#!/bin/sh\nexec java\n") + len("lib") + len("VALUE = 1\n") + len("interpreter")
CODE_BYTES = (
    len("PACKAGE = 1\n") + len("Name: openultrasast\n") + len(RECORD) + len("#!/venv/bin/python\nfrom openultrasast.cli import main\n")
)


def test_the_stamp_digests_the_engine_apart_from_the_package_and_records_what_it_read(tmp_path):
    roots = tree(tmp_path)
    build = {"TASK_BASE_TAG": "base-1", "TASK_BASE_DIGEST": "sha256:" + "ab" * 32}
    stamp = stamp_of(tmp_path, roots, build)
    assert re.fullmatch(r"[0-9a-f]{64}", stamp["digest"]) and re.fullmatch(r"[0-9a-f]{64}", stamp["code_digest"])
    assert stamp["digest"] != stamp["code_digest"]
    # The instrument: each part says how many entries and bytes it read, so a stamp over nothing cannot pass.
    assert (stamp["files"], stamp["bytes"]) == (5, ENGINE_BYTES)
    assert stamp["roots"] == [str(root) for root in roots]
    assert stamp["build"] == build
    # The code: the package and its dist-info as directories, its script as a file, and the driver.
    packages = site(roots)
    assert stamp["code"]["package"] == "openultrasast"
    assert stamp["code"]["paths"] == sorted(
        [
            str(roots[1] / "bin" / "ousast"),
            str(packages / "openultrasast"),
            str(packages / "openultrasast-1.0.dist-info"),
            str(tmp_path / "driver"),
        ]
    )
    assert (stamp["code"]["files"], stamp["code"]["bytes"]) == (5, CODE_BYTES + len("RUN = 1\n"))
    assert read_stamp(tmp_path / "stamp.json") == stamp


@pytest.mark.parametrize(
    "edit",
    [
        lambda tmp, roots: (site(roots) / "openultrasast" / "__init__.py").write_text("PACKAGE = 2\n"),
        lambda tmp, roots: (site(roots) / "openultrasast" / "added.py").write_text("x = 2\n"),
        lambda tmp, roots: (site(roots) / "openultrasast-1.0.dist-info" / "METADATA").write_text("Version: 2\n"),
        lambda tmp, roots: (roots[1] / "bin" / "ousast").write_text("#!/venv/bin/python\nfrom openultrasast.cli import other\n"),
        lambda tmp, roots: (tmp / "driver" / "e0.py").write_text("RUN = 2\n"),
        lambda tmp, roots: (tmp / "driver" / "e1.py").write_text("E1 = 1\n"),
    ],
    ids=["package-module", "package-added", "dist-info", "script", "driver", "driver-added"],
)
def test_the_package_and_the_driver_change_the_code_digest_and_not_the_engine_digest(tmp_path, edit):
    """Amendment 17: adding E1's code does not void the rows E0 stored, since the engine digest is the cache key's."""
    roots = tree(tmp_path)
    before = stamp_of(tmp_path, roots)
    edit(tmp_path, roots)
    after = write_stamp(tmp_path / "after.json", roots, {}, driver=[tmp_path / "driver"])
    assert after["digest"] == before["digest"]
    assert after["code_digest"] != before["code_digest"]
    # A stamp written before the edit no longer describes the code: the run refuses it.
    with pytest.raises(StampRefused, match="the package and the driver no longer digest to the stamp"):
        check_image(tmp_path / "stamp.json", environ_for(before))


@pytest.mark.parametrize(
    ("edit", "build"),
    [
        (lambda tmp, roots: (roots[0] / "lib" / "joern.jar").write_bytes(b"other bytes"), {}),
        (lambda tmp, roots: (site(roots) / "dependency" / "module.py").write_text("VALUE = 2\n"), {}),
        (lambda tmp, roots: (site(roots) / "added").mkdir() or (site(roots) / "added" / "x.py").write_text("x\n"), {}),
        (lambda tmp, roots: (roots[1] / "bin" / "python").write_text("another interpreter"), {}),
        (lambda tmp, roots: None, {"TASK_BASE_DIGEST": "sha256:" + "cd" * 32}),
    ],
    ids=["engine", "dependency", "dependency-added", "interpreter", "base-image"],
)
def test_the_engine_the_environment_and_the_base_image_change_the_engine_digest_and_not_the_code_digest(tmp_path, edit, build):
    roots = tree(tmp_path)
    before = stamp_of(tmp_path, roots)
    edit(tmp_path, roots)
    after = write_stamp(tmp_path / "after.json", roots, build, driver=[tmp_path / "driver"])
    assert after["digest"] != before["digest"]
    assert after["code_digest"] == before["code_digest"]


@pytest.mark.parametrize(
    "edit",
    [
        lambda engine, venv: (engine / "lib" / "joern.jar").write_bytes(b"other bytes"),
        lambda engine, venv: (venv / "added.py").write_text("x = 2\n"),
        lambda engine, venv: (engine / "joern").chmod(0o644),
        lambda engine, venv: ((engine / "current").unlink(), (engine / "current").symlink_to("other")),
        lambda engine, venv: (venv / "bin" / "python").rename(venv / "bin" / "python3"),
    ],
    ids=["bytes", "added", "mode", "link", "renamed"],
)
def test_any_change_of_a_stamped_file_changes_the_content_digest(tmp_path, edit):
    roots = tree(tmp_path)
    before = content_digest(roots)
    edit(*roots)
    assert content_digest(roots) != before


def test_a_byte_code_cache_written_at_run_time_does_not_change_either_digest(tmp_path):
    roots = tree(tmp_path)
    before = stamp_of(tmp_path, roots)
    (site(roots) / "openultrasast" / "__pycache__" / "other.cpython-312.pyc").write_bytes(b"written when E0 imports")
    (site(roots) / "dependency" / "stray.pyc").write_bytes(b"x")
    (tmp_path / "driver" / "__pycache__").mkdir()
    (tmp_path / "driver" / "__pycache__" / "e0.cpython-312.pyc").write_bytes(b"x")
    after = write_stamp(tmp_path / "after.json", roots, {}, driver=[tmp_path / "driver"])
    assert (after["digest"], after["code_digest"]) == (before["digest"], before["code_digest"])


def test_the_run_is_admitted_when_the_asserted_digest_names_the_engine_digest(tmp_path):
    roots = tree(tmp_path)
    stamp = stamp_of(tmp_path, roots)
    assert check_image(tmp_path / "stamp.json", environ_for(stamp)) == stamp
    # Docker prints an id as `sha256:<hex>`, podman as the bare hex: either names the stamp.
    assert check_image(tmp_path / "stamp.json", environ_for(stamp, "sha256:")) == stamp
    # The code digest is no engine digest: asserting it refuses the run.
    with pytest.raises(StampRefused, match="does not match the image stamp"):
        check_image(tmp_path / "stamp.json", {"OUSAST_ENGINE_IMAGE_DIGEST": stamp["code_digest"]})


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
    stamp_of(tmp_path, tree(tmp_path))
    with pytest.raises(StampRefused, match=message):
        check_image(tmp_path / "stamp.json", environ)


def test_the_run_is_refused_outside_a_stamped_image(tmp_path):
    with pytest.raises(StampRefused, match="no image stamp"):
        check_image(tmp_path / "absent.json", {"OUSAST_ENGINE_IMAGE_DIGEST": "ab" * 32})


def test_the_run_is_refused_when_the_engine_files_no_longer_digest_to_the_stamp(tmp_path):
    """A tree mounted over the environment, or a hand edit: the stamp no longer describes the engine that runs."""
    roots = tree(tmp_path)
    stamp = stamp_of(tmp_path, roots)
    (site(roots) / "dependency" / "module.py").write_text("VALUE = 2\n")
    with pytest.raises(StampRefused, match="the engine files under the stamped roots no longer digest to the stamp"):
        check_image(tmp_path / "stamp.json", environ_for(stamp))


@pytest.mark.parametrize("part", ["build", "code"])
def test_a_hand_edited_stamp_is_refused(tmp_path, part):
    roots = tree(tmp_path)
    stamp_of(tmp_path, roots)
    data = json.loads((tmp_path / "stamp.json").read_text())
    if part == "build":
        data["build"] = {"TASK_BASE_DIGEST": "sha256:" + "00" * 32}
    else:  # a code path more would hide part of the environment from the engine digest
        data["code"]["paths"].append(str(site(roots) / "dependency"))
    (tmp_path / "stamp.json").write_text(json.dumps(data))
    with pytest.raises(StampRefused, match="does not digest to its own digest"):
        read_stamp(tmp_path / "stamp.json")
    (tmp_path / "stamp.json").write_text("not json")
    with pytest.raises(StampRefused, match="cannot be read"):
        read_stamp(tmp_path / "stamp.json")


def test_a_stamp_of_the_first_version_is_refused_with_what_to_do(tmp_path):
    body = {"version": 1, "roots": ["/opt/joern-cli"], "content": "ab" * 32, "files": 1, "bytes": 1, "build": {}}
    (tmp_path / "stamp.json").write_text(json.dumps({**body, "digest": image_stamp._self_digest(body)}))
    with pytest.raises(StampRefused, match="rebuild the image"):
        read_stamp(tmp_path / "stamp.json")


def test_a_stamp_is_not_written_over_a_missing_root_no_file_or_no_package(tmp_path):
    with pytest.raises(StampRefused, match="does not exist"):
        write_stamp(tmp_path / "stamp.json", [tmp_path / "absent"], {}, driver=[driver(tmp_path)])
    roots = tree(tmp_path)
    with pytest.raises(StampRefused, match="does not exist"):
        write_stamp(tmp_path / "stamp.json", roots, {}, driver=[tmp_path / "no-driver"])
    # Without the package installed under the roots there is no code to digest apart from the engine.
    with pytest.raises(StampRefused, match="openultrasast is not installed under the stamped roots"):
        write_stamp(tmp_path / "stamp.json", [roots[0]], {}, driver=[driver(tmp_path)])
    # Two installs of the package: the stamp cannot say which one runs.
    (site(roots) / "openultrasast-2.0.dist-info").mkdir()
    (site(roots) / "openultrasast-2.0.dist-info" / "RECORD").write_text("")
    with pytest.raises(StampRefused, match="installed more than once"):
        write_stamp(tmp_path / "stamp.json", roots, {}, driver=[driver(tmp_path)])
    assert not (tmp_path / "stamp.json").exists()


def test_the_command_writes_with_the_build_arguments_and_shows_the_engine_digest_or_both(tmp_path, monkeypatch, capsys):
    roots = tree(tmp_path)
    monkeypatch.setenv("TASK_BASE_TAG", "base-8efad0d")
    monkeypatch.setenv("TASK_BASE_DIGEST", "sha256:" + "ac" * 32)
    path = tmp_path / "out" / "stamp.json"
    arguments = [part for root in roots for part in ("--root", str(root))]
    assert main(["write", "--path", str(path), *arguments, "--driver", str(driver(tmp_path))]) == 0
    stamp = read_stamp(path)
    assert stamp["build"] == {"TASK_BASE_TAG": "base-8efad0d", "TASK_BASE_DIGEST": "sha256:" + "ac" * 32}
    capsys.readouterr()
    # `show` prints the engine digest alone, so the run recipe (`OUSAST_ENGINE_IMAGE_DIGEST=$(... show)`) is unchanged.
    assert main(["show", "--path", str(path)]) == 0
    assert capsys.readouterr().out.strip() == stamp["digest"]
    assert main(["show", "--all", "--path", str(path)]) == 0
    assert capsys.readouterr().out.splitlines() == [f"engine {stamp['digest']}", f"code {stamp['code_digest']}"]
    (roots[0] / "lib" / "joern.jar").write_bytes(b"changed")
    assert main(["show", "--path", str(path)]) == 2
    assert "no longer digest to the stamp" in capsys.readouterr().err


def test_the_default_roots_are_the_engine_the_runtime_and_the_python_environment_and_the_code_is_apart():
    assert image_stamp.ENGINE_ROOTS == ("/opt/joern-cli", "/opt/java/openjdk", "/venv")
    assert image_stamp.DRIVER_ROOT == "/app/benchmarks/driver" and image_stamp.PACKAGE == "openultrasast"
    assert Path("/etc/openultrasast/image-stamp.json") == image_stamp.STAMP_PATH


def test_the_running_code_must_lie_under_the_stamped_code(tmp_path):
    """The package and the driver run from where the stamp digested them; a module of the environment that is not the
    package, or a source tree put first on the path, refuses the run."""
    roots = tree(tmp_path)
    stamp = stamp_of(tmp_path, roots)
    image_stamp.verify_running(stamp, [site(roots) / "openultrasast" / "__init__.py", tmp_path / "driver" / "e0.py"])
    elsewhere = [
        site(roots) / "dependency" / "module.py",
        tmp_path / "src" / "openultrasast" / "__init__.py",
        # A sibling whose name starts with a stamped root's name is not under it: a prefix test would admit these.
        tmp_path / "driverx" / "e0.py",
        site(roots) / "openultrasast_x" / "__init__.py",
        site(roots) / "openultrasast-1.0.dist-info-x" / "RECORD",
    ]
    for path in elsewhere:
        with pytest.raises(StampRefused, match="is not under the stamped roots of the code"):
            image_stamp.verify_running(stamp, [path])


def test_a_stamp_is_not_written_when_the_engine_roots_hold_nothing_but_the_code(tmp_path):
    """The engine digest's own instrument: a stamp whose engine part read no file names no engine, even when the code
    part read the package."""
    roots = tree(tmp_path)
    (site(roots) / "dependency" / "module.py").unlink()
    (roots[1] / "bin" / "python").unlink()
    with pytest.raises(StampRefused, match="the stamp read no file under"):
        write_stamp(tmp_path / "stamp.json", [roots[1]], {}, driver=[driver(tmp_path)])
    assert not (tmp_path / "stamp.json").exists()


@pytest.mark.parametrize("where", ["inside", "the-root"])
def test_a_driver_root_under_an_engine_root_is_refused_at_build_time(tmp_path, where):
    """A driver directory inside an engine root would move those engine files out of the engine digest."""
    roots = tree(tmp_path)
    inside = roots[0] / "lib" if where == "inside" else roots[0]
    with pytest.raises(StampRefused, match="lies under the engine root"):
        write_stamp(tmp_path / "stamp.json", roots, {}, driver=[inside])
    assert not (tmp_path / "stamp.json").exists()


def _owned_dependency(roots: list[Path]) -> None:
    """The dependency as `pip install` lays it out: its own dist-info whose RECORD lists its module and a script."""
    info = site(roots) / "dependency-2.0.dist-info"
    info.mkdir()
    (info / "RECORD").write_text("dependency/module.py,sha256=x,10\ndependency-2.0.dist-info/RECORD,,\n../../../bin/python,,\n")


@pytest.mark.parametrize(
    "claimed",
    ["dependency/module.py", "dependency/__init__.py", "dependency-2.0.dist-info/METADATA", "../../../bin/python"],
    ids=["its-file", "its-package", "its-dist-info", "its-script"],
)
def test_a_record_that_claims_another_distributions_entry_is_refused_at_build_time(tmp_path, claimed):
    """Otherwise a RECORD line could move part of the environment out of the engine digest into the code digest."""
    roots = tree(tmp_path)
    _owned_dependency(roots)
    record = site(roots) / "openultrasast-1.0.dist-info" / "RECORD"
    record.write_text(RECORD + f"{claimed},,\n")
    with pytest.raises(StampRefused, match="owned by another distribution"):
        write_stamp(tmp_path / "stamp.json", roots, {}, driver=[driver(tmp_path)])
    assert not (tmp_path / "stamp.json").exists()


def test_another_distribution_beside_the_package_is_kept_in_the_engine_digest(tmp_path):
    roots = tree(tmp_path)
    _owned_dependency(roots)
    stamp = stamp_of(tmp_path, roots)
    assert not any("dependency" in path for path in stamp["code"]["paths"])
    assert stamp["files"] == 6  # the dependency's RECORD is an engine file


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
    standard = {"__future__", "argparse", "csv", "hashlib", "json", "os", "re", "shutil", "stat", "sys", "collections.abc", "pathlib"}
    assert imported <= {*standard, "typing"}


def test_a_root_given_as_a_link_is_read_as_the_link(tmp_path):
    roots = tree(tmp_path)
    alias = tmp_path / "alias"
    alias.symlink_to(roots[0])
    # A root is walked where it is; a link above the files is not followed into another tree.
    assert os.path.islink(alias)
    with pytest.raises(StampRefused, match="is a link"):
        write_stamp(tmp_path / "stamp.json", [alias, roots[1]], {}, driver=[driver(tmp_path)])

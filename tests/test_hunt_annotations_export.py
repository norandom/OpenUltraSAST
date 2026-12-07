"""The export of the keyed commit: what the engine is built from."""

import gc
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from hunt_annotations_fixtures import (
    _CENSUS,
    _DOMINANCE_ROWS,
    _FLOW,
    _HELPER,
    _IMAGE_DIGEST,
    _ORIGIN,
    PY_APP,
    _answers,
    _cached_tree,
    _Counting,
    _features,
    _git_in,
    _ignored_checkout,
    _joern_installation,
    _key_of,
    _run,
    _stored_then_hit,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import commit_export
from openultrasast.memory import FileStore


def _snapshot(root):
    """Every regular file under `root` with its bytes and whether it is executable; symbolic links by their target."""
    files, links = {}, {}
    for folder, directories, names in os.walk(root):
        for name in [*directories, *names]:
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                links[relative] = os.readlink(path)
            elif path.is_file():
                files[relative] = (path.read_bytes(), os.access(path, os.X_OK))
    return files, links


def _committed_blobs(root):
    """The regular files of HEAD as git stores them: path to bytes, and whether the mode is 100755."""
    listing = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z", "HEAD"], capture_output=True, check=True).stdout
    blobs = {}
    for entry in filter(None, listing.split(b"\0")):
        meta, path = entry.split(b"\t", 1)
        mode, _, oid = meta.split()
        if mode in (b"100644", b"100755"):
            data = subprocess.run(["git", "-C", str(root), "cat-file", "blob", oid.decode()], capture_output=True, check=True).stdout
            blobs[path.decode()] = (data, mode == b"100755")
    return blobs


class _SnapshotsTheBuild(_Counting):
    """A counting engine that records the tree every build was pointed at, as it stood when the build started."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.build_roots = []
        self.trees = []

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if not any(part.endswith(".sc") for part in parts):
            # `joern-parse <heap> <root> --output <cpg>` and `<frontend> <heap> <root> -o <cpg>` alike.
            self.build_roots.append(Path(parts[2]))
            self.trees.append(_snapshot(Path(parts[2])))
        return super().__call__(command, **kwargs)


def _tricky_checkout(tmp_path):
    """A checkout git calls clean whose working tree is not its commit: an ignored `gen/x.js`, a tracked file
    modified under `--assume-unchanged`, a symbolic link, an executable file and a gitlink with its files."""
    root = tmp_path / "repo"
    root.mkdir()
    _git_in(root, "init", "-q")
    _git_in(root, "config", "user.name", "Fixture")
    _git_in(root, "config", "user.email", "fixture@example.invalid")
    (root / "app.py").write_text("class Plain {}\n")
    _git_in(root, "add", "app.py")
    _git_in(root, "commit", "-qm", "base")
    base = _git_in(root, "rev-parse", "HEAD")
    (root / "app.py").write_text(PY_APP)
    (root / "helper.py").write_text(_HELPER)
    (root / ".gitignore").write_text("gen/\n")
    (root / "run.sh").write_text("#!/bin/sh\necho run\n")
    (root / "run.sh").chmod(0o755)
    os.symlink("app.py", root / "link.py")
    sub = root / "sub"
    sub.mkdir()
    _git_in(sub, "init", "-q")
    _git_in(sub, "config", "user.name", "Fixture")
    _git_in(sub, "config", "user.email", "fixture@example.invalid")
    (sub / "inner.py").write_text("x = 1\n")
    _git_in(sub, "add", "inner.py")
    _git_in(sub, "commit", "-qm", "inner")
    _git_in(root, "add", "app.py", "helper.py", ".gitignore", "run.sh", "link.py", "sub")
    _git_in(root, "commit", "-qm", "head")
    _git_in(root, "remote", "add", "origin", _ORIGIN)
    head = _git_in(root, "rev-parse", "HEAD")
    (root / "gen").mkdir()
    (root / "gen" / "x.js").write_text("export const x = 1;\n")
    _git_in(root, "update-index", "--assume-unchanged", "helper.py")
    (root / "helper.py").write_text("def helper(name):\n    return name\n")
    modes = _git_in(root, "ls-tree", "HEAD")
    assert "120000 blob" in modes and "160000 commit" in modes and "100755 blob" in modes, modes
    assert _git_in(root, "status", "--porcelain", "--untracked-files=all") == ""
    files = [{"path": "app.py", "head_lines": [[4, 6]]}]
    return root, dict(id="fixture", repo="fixture/app", kind="ordinary", base=base, head=head, files=files)


def test_a_clean_checkout_is_built_from_its_commit_not_its_working_tree(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _tricky_checkout(tmp_path)
    # The instrument: the working tree does hold what the build must not see.
    assert (root / "gen" / "x.js").is_file() and (root / "link.py").is_symlink() and (root / "sub" / "inner.py").is_file()
    assert (root / "helper.py").read_text() != _HELPER
    store = FileStore(tmp_path / "store")
    engine = _SnapshotsTheBuild(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "stored"
    (build_root,) = engine.build_roots
    ((files, links),) = engine.trees
    assert build_root.resolve() != root.resolve() and root.resolve() not in build_root.resolve().parents, build_root
    committed = _committed_blobs(root)
    assert files == committed, sorted(set(files) ^ set(committed))
    assert links == {}
    assert files["helper.py"] == (_HELPER.encode("utf-8"), False) and files["run.sh"][1] is True
    assert not any(name.startswith(("gen/", "sub/", ".git/")) or name == "link.py" for name in files), sorted(files)
    # The bytes read are the graph's own files, read back from the export.
    assert row["provenance.joern.bytes_read"] == len(PY_APP.encode("utf-8"))
    gc.collect()
    assert not build_root.exists(), "the export outlived the change"


def test_a_dirty_checkout_is_built_from_its_working_tree_with_the_cache_off(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _tricky_checkout(tmp_path)
    (root / "extra.py").write_text("def sanitize(name):\n    return name\n")
    store = FileStore(tmp_path / "store")
    engine = _SnapshotsTheBuild(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    (build_root,) = engine.build_roots
    assert build_root == root
    ((files, _),) = engine.trees
    assert "extra.py" in files and "gen/x.js" in files
    assert row["provenance.joern.ok"] is True, row
    assert row["provenance.joern.cache"] == "off_dirty_tree"


class _PicksTheMajorityLanguage(_Counting):
    """A counting engine whose graph holds the build tree's majority language, as joern-parse picks its frontend:
    three JavaScript files and one Python file are graphed as JavaScript (debugger, run RY-ignored-js)."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.tree = None

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        if not any(part.endswith(".sc") for part in parts):
            self.tree = Path(parts[2])
        if any(part.endswith("/census.sc") for part in parts):
            self.invocations += 1
            self.commands.append(parts)
            names = [path.relative_to(self.tree).as_posix() for path in sorted(self.tree.rglob("*")) if path.is_file()]
            names = [name for name in names if not name.startswith(".git/")]
            python = [name for name in names if name.endswith(".py")]
            javascript = [name for name in names if name.endswith(".js")]
            files = javascript if len(javascript) > len(python) else python
            return self._fenced(command, {**_CENSUS, "files": str(len(files)), "file_names": files})
        return super().__call__(command, **kwargs)


def test_two_checkouts_of_one_commit_share_one_key_and_one_row(tmp_path, monkeypatch):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    clean, change = _cached_tree(tmp_path)
    ignored = _ignored_checkout(clean, tmp_path / "ignored")
    store = FileStore(tmp_path / "store")
    # The checkout with the ignored files first: handed its working tree, this engine graphs JavaScript only.
    first_engine = _PicksTheMajorityLanguage(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (first,) = _run(monkeypatch, store, ignored, change, [("app.py", 4)], first_engine)
    assert first_engine.invocations > 0
    assert first["provenance.joern.ok"] is True, first
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"]
    assert first["provenance.joern.cache"] == "stored"
    second_engine = _PicksTheMajorityLanguage(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (second,) = _run(monkeypatch, store, clean, change, [("app.py", 4)], second_engine)
    assert second_engine.invocations == 0
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(second) == _features(first)
    # And the stored row is the one the clean checkout computes for itself.
    (own,) = _run(monkeypatch, None, clean, change, [("app.py", 4)], _PicksTheMajorityLanguage(taint=[_FLOW], dominance=_DOMINANCE_ROWS))
    assert _features(own) == _features(first)


def test_a_python_build_keys_the_one_frontend_joern_parse_is_told(tmp_path, monkeypatch):
    # Task 2.7 reverses the rule of task 2.3 ("a joern-parse build keys every frontend it may run"): joern-parse is now
    # handed `--language pythonsrc`, so a Python build runs pysrc2cpg and no other frontend, whatever the tree's majority.
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    python = _joern_installation(tmp_path, monkeypatch)
    javascript = tmp_path / "joern-cli" / "frontends" / "jssrc2cpg" / "lib" / "io.joern.jssrc2cpg-4.0.625.jar"
    javascript.parent.mkdir(parents=True)
    javascript.write_bytes(b"jssrc2cpg 4.0.625")
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    first = _stored_then_hit(tmp_path, monkeypatch, store, root, change)
    build = _key_of(tmp_path, first)["build"]
    assert build["language"] == "python"
    # The instrument: on this installation the declared frontend's identity and every frontend's differ.
    declared = cpg_backend.engine_runtime_identity(include_tests=True, include_build_configs=True, language="python")
    assert declared != cpg_backend.engine_runtime_identity(include_tests=True, include_build_configs=True, language=None)
    assert build["engine"] == declared
    # A rebuilt jssrc2cpg is no reason to start the engine for a Python build; a rebuilt pysrc2cpg is another key.
    javascript.write_bytes(b"jssrc2cpg 4.0.625, rebuilt")
    engine = _answers()
    (second,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0 and second["provenance.joern.cache"] == "hit", second
    python.write_bytes(b"pysrc2cpg 4.0.625, rebuilt")
    engine = _answers()
    (third,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations > 0, "a changed frontend of the build's own language must start the engine"
    assert third["provenance.joern.cache"] == "stored"
    assert third["provenance.joern.cache_key"] != first["provenance.joern.cache_key"]


@pytest.mark.parametrize("path", [b"/etc/passwd", b"..", b"a/../../b.py", b"./a.py", b"a//b.py", b"a/", b".git/config", b"sub/.GIT/x"])
def test_a_path_no_checkout_would_write_refuses_the_export(path):
    with pytest.raises(commit_export._ExportRefused, match="no checkout would write"):
        commit_export._export_path(path)


def test_ordinary_paths_are_written_as_git_stores_them():
    for path in (b"app.py", b"src/.gitignore", b".github/workflows/ci.yml", b"a/b/c.py", b"caf\xc3\xa9.py"):
        assert commit_export._export_path(path) == path


def test_a_listed_path_that_escapes_refuses_the_export_before_anything_is_written(tmp_path, monkeypatch):
    root, _ = _cached_tree(tmp_path)
    revision = _git_in(root, "rev-parse", "HEAD")
    blob = _git_in(root, "rev-parse", "HEAD:app.py").encode("ascii")
    size = _git_in(root, "cat-file", "-s", "HEAD:app.py").encode("ascii")
    real = commit_export._git_bytes

    def listing(where, *args, **kwargs):
        printed = real(where, *args, **kwargs)
        # A crafted tree: the commit's own blob once more, under a name that climbs out of the export.
        return printed + b"100644 blob " + blob + b" " + size + b"\t../escaped.py\0" if "ls-tree" in args else printed

    monkeypatch.setattr(commit_export, "_git_bytes", listing)
    exports = Path(tempfile.gettempdir())
    before = set(exports.glob("ousast-export-*"))
    with pytest.raises(commit_export._ExportRefused, match="no checkout would write"):
        commit_export._export_commit(root, revision)
    assert set(exports.glob("ousast-export-*")) == before
    assert not any(exports.glob("escaped.py")) and not (tmp_path / "escaped.py").exists()


def test_a_listing_that_is_not_one_refuses_the_export_and_raises_nothing_else(tmp_path, monkeypatch):
    root, _ = _cached_tree(tmp_path)
    revision = _git_in(root, "rev-parse", "HEAD")
    blob = _git_in(root, "rev-parse", "HEAD:app.py").encode("ascii")
    real = commit_export._git_bytes

    def listing(where, *args, **kwargs):
        printed = real(where, *args, **kwargs)
        # A blob entry without its size, as `ls-tree` without `-l` or a damaged object store prints it.
        return printed + b"100644 blob " + blob + b" -\tcopy.py\0" if "ls-tree" in args else printed

    monkeypatch.setattr(commit_export, "_git_bytes", listing)
    with pytest.raises(commit_export._ExportRefused, match="no size"):
        commit_export._export_commit(root, revision)


def _no_regular_file(monkeypatch):
    # A commit of symbolic links and gitlinks only.
    monkeypatch.setattr(commit_export, "_export_entries", lambda root, revision: [])


def _stream_stops(monkeypatch):
    # git cat-file ends after the first blob: one file is written, the second never arrives.
    real, written = commit_export._write_blob, []

    def stopping(stream, base, permissions, oid, size, path):
        if written:
            raise commit_export._ExportRefused(f"git cat-file stopped inside blob {oid.decode()}")
        written.append(path)
        real(stream, base, permissions, oid, size, path)

    monkeypatch.setattr(commit_export, "_write_blob", stopping)


def _no_room(monkeypatch):
    # The file system under TMPDIR has no room for the commit's bytes.
    real = shutil.disk_usage
    monkeypatch.setattr(
        commit_export.shutil,
        "disk_usage",
        lambda path: real(path)._replace(free=0) if Path(path).name.startswith("ousast-export-") else real(path),
    )


_EXPORT_FAILURES = {"no-regular-file": _no_regular_file, "stream-stops": _stream_stops, "no-room": _no_room}


@pytest.mark.parametrize("failure", sorted(_EXPORT_FAILURES))
def test_an_export_that_fails_fails_the_row_and_is_never_stored(tmp_path, monkeypatch, failure):
    monkeypatch.setenv(module.JOERN_IMAGE_ENV, _IMAGE_DIGEST)
    root, change = _cached_tree(tmp_path, extra={"copy.py": PY_APP})
    store = FileStore(tmp_path / "store")
    exports = Path(tempfile.gettempdir())
    before = set(exports.glob("ousast-export-*"))
    _EXPORT_FAILURES[failure](monkeypatch)
    engine = _Counting(taint=[_FLOW], dominance=_DOMINANCE_ROWS)
    (row,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0, "no engine is pointed at an export that failed"
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"].startswith("source_unreadable: "), row["provenance.joern.reason"]
    assert row["feature.joern.flows"] == "source could not be read" and row["feature.joern.dominance"] == "source could not be read"
    assert row["provenance.joern.bytes_read"] == 0
    assert row["provenance.joern.cache"] == "not_stored"
    assert store.blob_names(module.JOERN_CACHE_PREFIX) == []
    assert set(exports.glob("ousast-export-*")) == before, "a failed export left a directory behind"

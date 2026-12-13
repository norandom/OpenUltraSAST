"""Fixtures shared by the hunt annotation tests: fixture trees, scripted engines and the cache harness."""

import json
import os
import shutil
import subprocess
from pathlib import Path

from openultrasast.cpg.backend import BEGIN, END
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt import annotations as module
from openultrasast.hunt.annotations import JOERN, engine_edge
from openultrasast.hunt.producers import Context


def repository(tmp_path, text, extra=None, lines=None, name="Fixture.java"):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    (tmp_path / name).write_text("class Plain {}\n")
    git("add", name)
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / name).write_text(text)
    for path, value in (extra or {}).items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(value)
        git("add", path)
    git("add", name)
    git("commit", "-qm", "head")
    change = dict(
        id="fixture",
        repo="fixture/app",
        kind="ordinary",
        base=base,
        head=git("rev-parse", "HEAD"),
        files=[{"path": name, "head_lines": lines or [[1, len(text.splitlines())]]}],
    )
    return tmp_path, change


# ---- the joern producer ----

PY_APP = """import os


def download(request):
    name = request.args.get("name")
    return open(os.path.join("/var/files", name)).read()
"""


TWO_HANDLERS = """def download(request):
    name = request.args.get("name")
    return open("/var/files/" + name).read()


def remove(request):
    name = request.args.get("name")
    return os.remove("/var/files/" + name)
"""


GO_APP = 'func download(request) {\n\tname := request.args["name"]\n\topen("/var/files/" + name)\n}\n'


_CENSUS = {"files": "1", "methods": "1", "file_names": ["app.py"], "overlays": "dataflowOss", "maxHeapMB": "2048"}


def _overlay_census(census=None):
    """The complete current overlay payload, derived from the reference census fixture."""
    return {**(_CENSUS if census is None else census), "contract_version": CENSUS_CONTRACT_VERSION, "calls": "1"}


_FLOW = {
    "sink": 'open(os.path.join("/var/files", name))',
    "sinkLine": "6",
    "sinkMethod": "download",
    "sinkFile": "app.py",
    "source": 'request.args.get("name")',
    "sourceKind": "framework",
    "sanitized": False,
    "length": 3,
    "trace": [
        'app.py:download:5 [call] request.args.get("name")',
        "app.py:download:5 [identifier] name",
        'app.py:download:6 [call] open(os.path.join("/var/files", name))',
    ],
}


_DOMINANCE_ROWS = [
    {
        "operation": 'db.execute("SELECT * FROM files WHERE id = " + name)',
        # Inside `download` (lines 4-6 of PY_APP): a row counts only if its own line lies in the asked span.
        "opLine": "6",
        "opMethod": "download",
        "opFile": "app.py",
        "viaCall": "",
        "viaLine": "",
        "viaFile": "",
        "dominatingGuards": ["assert_owner(request.user)"],
    },
    {
        "operation": 'db.execute("SELECT * FROM other")',
        "opLine": "9",
        "opMethod": "sibling",
        "opFile": "app.py",
        "viaCall": "",
        "viaLine": "",
        "viaFile": "",
        "dominatingGuards": [],
    },
]


_INVENTORY = {"kind": "operation_inventory_complete", "operations": 0, "scope": "structural"}


def _method(path, name, start, end, relationship="sibling"):
    """One `context_method` row as `dominance.sc` prints it (`contextRowsFor`, `location`)."""
    return {"kind": "context_method", "path": path, "function": name, "startLine": start, "endLine": end, "relationship": relationship}


def _dominance_context(methods, path="app.py"):
    """The context rows `dominance.sc` appends when asked with `contextEvidence=true`.

    A method is a name or a `(name, start, end)` triple. A bare name gets lines 1 to 99, a span that
    overlaps every function of these small fixtures, so for them the name alone decides resolution;
    the tests about lines give their spans explicitly.
    """
    rows = [{"kind": "context_summary"}]
    for method in methods:
        name, start, end = (method, 1, 99) if isinstance(method, str) else method
        rows.append(_method(path, name, start, end))
    if not methods:
        rows.append({"kind": "context_boundary", "reason": "context_scope_empty:contributor-scan"})
    return rows


def _save_overlaid(parts, cwd):
    """The build-time overlay step as Joern answers it: the overlaid graph saved under `<cwd>/workspace/<name>/cpg.bin`.

    The producer's backend does not keep a raw graph after a failed overlay step (design.md, Amendment 18), so a
    scripted overlay step that saved nothing would end every JavaScript and TypeScript session of these tests.
    """
    graph = Path(next(part for part in parts if part.startswith("cpgFile=")).split("=", 1)[1])
    saved = Path(cwd or graph.parent) / "workspace" / graph.name / "cpg.bin"
    saved.parent.mkdir(parents=True, exist_ok=True)
    saved.write_bytes(b"cpg+overlays")


class _ScriptedEngine:
    """A scripted engine at the process edge: the real JoernBackend over a fake JVM.

    The producer's instrument sits between the backend and the process boundary, so replacing the
    process call exercises the whole producer -- build, census, queries, causes, records -- with no
    engine installed. The payloads are the shapes the shipped scripts print between their fences:
    the taint flow mode (`trace=true`) always closes its answer with the `operation_inventory_complete`
    marker, and the dominance query, asked with `contextEvidence=true`, appends a `context_summary`
    row and one `context_method` row per method of the asked file (`dominance.sc`, `contextRowsFor`),
    or a `context_scope_empty` boundary when the file holds none.
    """

    def __init__(self, *, census=None, taint=(), dominance=(), exit_code=0, timeout=False, methods=("download", "remove")):
        self.census = _CENSUS if census is None else census
        self.taint = list(taint)
        self.dominance = list(dominance)
        self.methods = tuple(methods)
        self.exit_code = exit_code
        self.timeout = timeout
        self.builds = 0
        self.queries = []

    def _fenced(self, command, payload):
        return subprocess.CompletedProcess(args=command, returncode=0, stdout=f"{BEGIN}\n{json.dumps(payload)}\n{END}\n", stderr="")

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        script = next((part for part in parts if part.endswith(".sc")), "")
        if script:
            name = script.rsplit("/", 1)[-1]
            if name == "census.sc":
                return self._fenced(command, self.census)
            if name == "taint.sc":
                self.queries.append("taint")
                return self._fenced(command, [*self.taint, _INVENTORY])
            if name == "dominance.sc":
                self.queries.append("dominance")
                context = _dominance_context(self.methods) if "contextEvidence=true" in parts else []
                return self._fenced(command, [*self.dominance, *context])
            if name == "overlay.sc":
                _save_overlaid(parts, kwargs.get("cwd"))
                return self._fenced(command, _overlay_census(self.census))
            return self._fenced(command, {})
        self.builds += 1
        if self.timeout:
            raise subprocess.TimeoutExpired(cmd=parts[0], timeout=1)
        if self.exit_code == 0:
            for flag in ("--output", "-o"):
                if flag in parts:
                    built = Path(parts[parts.index(flag) + 1])
                    built.parent.mkdir(parents=True, exist_ok=True)
                    built.write_bytes(b"cpg")
                    break
        return subprocess.CompletedProcess(args=command, returncode=self.exit_code, stdout="", stderr="")


def _joern_row(tmp_path, monkeypatch, engine, text=PY_APP, name="app.py", line=4):
    root, change = repository(tmp_path, text, lines=[[line, line]], name=name)
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    return JOERN.compute(root, change, name, line, Context(root, change))


# ---- an unreadable answer is a failure, never a clean "no path" ----


class _SequencedEngine(_ScriptedEngine):
    """A scripted engine whose taint and dominance queries answer from a list, one item per query.

    An item is a payload to print between the fences, an int exit status, or "timeout".
    """

    def __init__(self, *, taint_answers=(), dominance_answers=(), **kwargs):
        super().__init__(**kwargs)
        self.taint_answers = list(taint_answers)
        self.dominance_answers = list(dominance_answers)

    def _answer(self, command, item):
        if item == "timeout":
            raise subprocess.TimeoutExpired(cmd=str(command[0]), timeout=1)
        if isinstance(item, int):
            return subprocess.CompletedProcess(args=command, returncode=item, stdout="", stderr="")
        return self._fenced(command, item)

    def __call__(self, command, **kwargs):
        name = next((str(part) for part in command if str(part).endswith(".sc")), "").rsplit("/", 1)[-1]
        if name == "taint.sc" and self.taint_answers:
            self.queries.append("taint")
            return self._answer(command, self.taint_answers.pop(0))
        if name == "dominance.sc" and self.dominance_answers:
            self.queries.append("dominance")
            return self._answer(command, self.dominance_answers.pop(0))
        return super().__call__(command, **kwargs)


# ---- a row counts only if its own file and line lie in the asked span ----
#
# Both scripts answer about a superset of the question: `filename.endsWith(file)` admits a twin file of
# the same tail, a name matches every method of that name, and an empty name asks about the whole file.
# The payloads below are the shapes the real engine printed for these trees on 2026-12-05 (pysrc and
# jssrc, the tree mounted read-only): repo-relative paths, engine end lines that can pass the source's.

TS_CLEAN_MAIN = """export function main(req: any, res: any): void {
  res.send("x");
}
"""


TS_VULN_MAIN = """import * as fs from "fs";

export function main(req: any, res: any): void {
  const name: string = req.query.name;
  res.send(fs.readFileSync("/var/config/" + name, "utf8"));
}
"""


TS_DUP = """import * as fs from "fs";

export class A {
  read(req: any, res: any): void {
    res.send("ok");
  }
}

export class B {
  read(req: any, res: any): void {
    const name: string = req.query.name;
    res.send(fs.readFileSync("/var/config/" + name, "utf8"));
  }
}

export const ping = (req: any, res: any): void => {
  res.send("ok");
};

exports.z = function (req: any, res: any) {
  const name = req.query.name;
  res.send(fs.readFileSync("/var/config/" + name, "utf8"));
};
"""


PY_VIEWS = """import os


class A:
    def get(self, request):
        return "ok"


class B:
    def get(self, request):
        name = request.args.get("name")
        return open(os.path.join("/var/files", name)).read()
"""


PY_MODULE = """import os

name = input()
open(name)


def f(request):
    n = request.args.get("x")
    return open(n)
"""


# Repeated method names (task 2.8): a decorated getter and setter of one name, each holding its own flow; Joern
# names them `value` (6-9) and `value1` (10-13), each from its decorator (measured in the image, 2026-12-06).
TS_DECORATED_ACCESSORS = """import * as fs from "fs";
declare const req: any;

export class Store {
  cache = "";
  @Get()
  get value(): string {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  @Dec()
  set value(v: string) {
    this.cache = fs.readFileSync("/s/" + req.query.s, "utf8") + v;
  }
}
"""


# A function really named `value1` (4-13) around a class whose setter Joern also names `value1` (9-11).
TS_ENCLOSED = """import * as fs from "fs";
declare const req: any;

export function value1() {
  return class {
    get value(): string {
      return fs.readFileSync("/g/" + req.query.g, "utf8");
    }
    set value(v: string) {
      this.c = fs.readFileSync("/s/" + req.query.s, "utf8") + v;
    }
  };
}
"""


# A setter holding a function of its own name. Joern: the getter `value` 4-6, the inner function `value` 8-8, the
# setter `value1` 7-10 (measured in the image, 2026-12-06, review of task 2.8).
JS_INNER_SAME_NAME = """const fs = require("fs");

class Plain {
  get value() {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  set value(v) {
    function value() { return 1; }
    this.c = fs.readFileSync("/s/" + req.query.s, "utf8") + v + value();
  }
}

module.exports = { Plain };
"""


# A setter holding an object literal with a method of its own name. Joern: the getter `value` 5-7, the literal's
# method `value` 9-9, the setter `value1` 8-11 (measured in the image, 2026-12-06, review of task 2.8).
TS_OBJECT_SAME_NAME = """import * as fs from "fs";
declare const req: any;

export class Plain {
  get value(): string {
    return fs.readFileSync("/g/" + req.query.g, "utf8");
  }
  set value(v: string) {
    const o = { value(): number { return 1; } };
    this.c = fs.readFileSync("/s/" + req.query.s, "utf8") + v + o.value();
  }
}
"""


def _flow_at(path, line, method):
    """A flow row whose sink is `path:line`, in the shape `taint.sc` prints with `trace=true`."""
    where = f"{path.rsplit('/', 1)[-1]}:{method}:{line}"
    return {
        **_FLOW,
        "sink": 'fs.readFileSync("/var/config/" + name, "utf8")',
        "sinkFile": path,
        "sinkLine": str(line),
        "sinkMethod": method,
        "inLabeledScope": True,
        "trace": [f"{where} [CALL] req.query.name", f"{where} [IDENTIFIER] name"],
    }


def _taint_answer(*flows):
    """Flow rows, their inventory rows, and the closing marker, as the flow mode prints them."""
    inventory = [
        {"kind": "operation_inventory", "inventoryFile": f["sinkFile"], "inventoryLine": f["sinkLine"], "inventoryMethod": f["sinkMethod"]}
        for f in flows
    ]
    return [*flows, *inventory, {**_INVENTORY, "operations": len(flows)}]


class _Answering(_ScriptedEngine):
    """A scripted engine that answers every taint and dominance question with one fixed payload, verbatim."""

    def __call__(self, command, **kwargs):
        name = next((str(part) for part in command if str(part).endswith(".sc")), "").rsplit("/", 1)[-1]
        if name == "taint.sc":
            self.queries.append("taint")
            return self._fenced(command, self.taint)
        if name == "dominance.sc":
            self.queries.append("dominance")
            return self._fenced(command, self.dominance)
        return super().__call__(command, **kwargs)


def _ask(tmp_path, monkeypatch, files, asks, *, taint, dominance, engine_type=_Answering):
    """The joern producer's rows for each `(path, line)` of `asks`, over one tree and one engine session."""
    (first, text), *rest = files.items()
    (tmp_path / first).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(tmp_path, text, extra=dict(rest), name=first)
    # The TypeScript build goes through the declared frontend, which the backend looks up on PATH; the
    # scripted engine answers every invocation, so the stand-in is never run.
    stubs = tmp_path.parent / f"{tmp_path.name}-bin"
    stubs.mkdir(exist_ok=True)
    for name in ("joern", "joern-parse", "jssrc2cpg", "pysrc2cpg"):
        (stubs / name).write_text("#!/bin/sh\nexit 99\n")
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}")
    change["files"] = [{"path": path, "head_lines": [[1, len(body.splitlines())]]} for path, body in files.items()]
    census = {**_CENSUS, "files": str(len(files)), "file_names": list(files)}
    engine = engine_type(census=census, taint=taint, dominance=dominance)
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    ctx = Context(root, change)
    return [JOERN.compute(root, change, path, line, ctx) for path, line in asks]


# ---- a changed decorator line belongs to the function it decorates (design.md, Amendment 4) ----
#
# A source span starts at the `def` or at the method's name, never at its decorators: Python's tree puts the
# decorators beside the function in a `decorated_definition`, TypeScript's beside the method in the class body.
# Before task 2.5 a changed decorator line was a module-level location, so a changed auth decorator read "no
# source-to-sink path" and an empty dominance answer while its function held both.

_DECORATOR_LINE = "@login_required\n"


PY_DECORATED = """import os

from flask import Flask, request, send_file

from auth import login_required

app = Flask(__name__)


@app.route("/download")
@login_required
def download():
    name = request.args.get("name")
    return send_file(os.path.join("/var/files", name))
"""


def _decorator_change(tmp_path):
    """A change whose only changed line is `@login_required` (line 11): the base holds the function without it."""
    root, base = repository(tmp_path, PY_DECORATED.replace(_DECORATOR_LINE, ""), name="app.py")
    (root / "app.py").write_text(PY_DECORATED)
    _git_in(root, "commit", "-qam", "decorator")
    head = _git_in(root, "rev-parse", "HEAD")
    # The instrument: the change is one added line, the decorator, and nothing else.
    assert _git_in(root, "diff", "--numstat", base["head"], head) == "1\t0\tapp.py"
    assert PY_DECORATED.splitlines()[10] == _DECORATOR_LINE.strip()
    change = {**base, "base": base["head"], "head": head, "files": [{"path": "app.py", "head_lines": [[11, 11]]}]}
    return root, change


# ---- the cache through the memory store (task 2.3) ----
#
# A Joern result is stored under a key over everything its answer depends on, a model answer under its request
# digest, sample index and model version, both through the store's blob calls. Every test here uses a FileStore
# under tmp_path: none reads `.env`, none opens the store `OUSAST_MEMORY` names, none touches the network.

_IMAGE_DIGEST = "sha256:" + "cd" * 32


_ORIGIN = "https://example.invalid/fixture/app.git"


def _git_in(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _cached_tree(tmp_path, text=PY_APP, name="app.py", extra=None, origin=_ORIGIN):
    """A fixture repository under tmp_path/repo, with an origin remote unless `origin` is empty."""
    root = tmp_path / "repo"
    root.mkdir()
    root, change = repository(root, text, extra=extra, name=name)
    if origin:
        _git_in(root, "remote", "add", "origin", origin)
    return root, change


def _stub_frontends(tmp_path, monkeypatch):
    """Stand-ins on PATH for the frontends a TypeScript or JavaScript build looks up; the scripted engine answers instead."""
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    for name in ("joern", "joern-parse", "jssrc2cpg", "pysrc2cpg"):
        (stubs / name).write_text("#!/bin/sh\nexit 99\n")
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}")


def _stub_python_frontends(tmp_path, monkeypatch):
    """Fill missing Python-route tools without overriding a test's explicit Joern installation."""
    missing = [name for name in ("joern", "joern-parse", "pysrc2cpg") if shutil.which(name) is None]
    if not missing:
        return
    stubs = tmp_path.parent / "python-frontend"
    stubs.mkdir(exist_ok=True)
    for name in missing:
        launcher = stubs / name
        launcher.write_text("#!/bin/sh\nexit 99\n")
        launcher.chmod(0o755)
    paths = [path for path in os.environ.get("PATH", "").split(os.pathsep) if path != str(stubs)]
    monkeypatch.setenv("PATH", os.pathsep.join((str(stubs), *paths)))


class _Counting(_ScriptedEngine):
    """A scripted engine that counts every invocation it receives, start-up and query alike, and keeps the commands."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.invocations = 0
        self.commands = []

    def __call__(self, command, **kwargs):
        self.invocations += 1
        self.commands.append([str(part) for part in command])
        return super().__call__(command, **kwargs)


class _CountingAnswers(_Counting, _Answering):
    """A counting engine that answers every taint and dominance question with one fixed payload."""


def _run(monkeypatch, store, root, change, asks, engine, probe="on"):
    """One producer run: a fresh Context over the tree, `engine` at the process edge; the rows of `asks`."""
    _stub_python_frontends(root, monkeypatch)
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", probe)
    producer = module.joern_producer(store)
    ctx = Context(root, change)
    return [producer.compute(root, change, path, line, ctx) for path, line in asks]


def _features(row):
    """The annotation the driver is handed, as bytes."""
    return json.dumps({key: value for key, value in row.items() if key.startswith("feature.")}, sort_keys=True).encode("utf-8")


def _entry_path(tmp_path, key):
    return tmp_path / "store" / module.JOERN_CACHE_PREFIX / f"{key}.json"


_TWO_FILE_CENSUS = {**_CENSUS, "files": "2", "file_names": ["app.py", "copy.py"]}


_TWO_FILE_DOMINANCE = [
    *_DOMINANCE_ROWS,
    {"kind": "context_summary"},
    _method("app.py", "download", 4, 6),
    _method("copy.py", "download", 4, 6),
]


def _answers():
    return _CountingAnswers(census=_TWO_FILE_CENSUS, taint=[_FLOW, _INVENTORY], dominance=_TWO_FILE_DOMINANCE)


def _stored_then_hit(tmp_path, monkeypatch, store, root, change):
    """Store the row of app.py:4, then prove this harness hits on unchanged input before anything is changed."""
    (first,) = _run(monkeypatch, store, root, change, [("app.py", 4)], _answers())
    assert first["provenance.joern.ok"] is True, first
    assert first["provenance.joern.cache"] == "stored"
    engine = _answers()
    (again,) = _run(monkeypatch, store, root, change, [("app.py", 4)], engine)
    assert engine.invocations == 0 and again["provenance.joern.cache"] == "hit", again
    return first


def _key_of(tmp_path, row):
    return json.loads(_entry_path(tmp_path, row["provenance.joern.cache_key"]).read_bytes())["key"]


def _joern_installation(tmp_path, monkeypatch):
    """A Joern installation on PATH as `joern_version` and `engine_runtime_identity` read one: the launchers,
    the joern-cli jar that names the version, and the Python frontend's jar. Returns that jar."""
    home = tmp_path / "joern-cli"
    (home / "lib").mkdir(parents=True)
    (home / "lib" / "io.joern.joern-cli-4.0.625.jar").write_bytes(b"joern-cli 4.0.625")
    jar = home / "frontends" / "pysrc2cpg" / "lib" / "io.joern.pysrc2cpg-4.0.625.jar"
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b"pysrc2cpg 4.0.625")
    for name in ("joern", "joern-parse"):
        (home / name).write_text("#!/bin/sh\nexit 99\n")
        (home / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{home}{os.pathsep}{os.environ.get('PATH', '')}")
    return jar


_HELPER = "def helper(name):\n    return name.strip()\n"


def _ignored_checkout(root, target):
    """Another checkout of the same commit and origin whose working tree holds git-ignored JavaScript files, ignored
    by its own `.git/info/exclude`, so the commit is the same."""
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(root), str(target)], check=True, capture_output=True)
    _git_in(target, "remote", "set-url", "origin", _ORIGIN)
    (target / ".git" / "info").mkdir(exist_ok=True)
    (target / ".git" / "info" / "exclude").write_text("gen/\n")
    (target / "gen").mkdir()
    for name in ("a", "b", "c"):
        (target / "gen" / f"{name}.js").write_text(f"export function {name}(x) {{ return x + 1; }}\n")
    assert _git_in(target, "rev-parse", "HEAD") == _git_in(root, "rev-parse", "HEAD")
    assert _git_in(target, "status", "--porcelain", "--untracked-files=all") == ""
    return target


# Python's frontend numbers nothing: a function and a function of its own name written inside it are both `value`, and
# the inner row ends where the outer one does. Measured in the image, 2026-12-06 (remediation of task 2.8): the outer
# `value` 5-8, the inner `value` 6-8 (its source span is 6-7).
PY_INNER_FUNCTION = """import os
from flask import request


def value(request):
    def value():
        return "x"
    return open(os.path.join("/v", request.args.get("v"))).read() + value()
"""


# A property setter holding a function of its own name. Measured as above: the getter `value` 7-10, the setter
# `value` 11-14, the inner `value` 12-14 (source spans 7-8, 11-14 with its decorator on 10, and 12-13).
PY_INNER_SETTER = """import os
from flask import request


class Plain:
    @property
    def value(self):
        return open(os.path.join("/g", request.args.get("g"))).read()

    @value.setter
    def value(self, v):
        def value():
            return "x"
        self.c = open(os.path.join("/s", request.args.get("s"))).read() + v + value()
"""

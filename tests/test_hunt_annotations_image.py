"""The joern producer in the shipped image: the real engine, the cache, the process edge."""

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from hunt_annotations_fixtures import (
    JS_INNER_SAME_NAME,
    PY_APP,
    PY_DECORATED,
    PY_INNER_FUNCTION,
    PY_INNER_SETTER,
    PY_VIEWS,
    TS_CLEAN_MAIN,
    TS_DECORATED_ACCESSORS,
    TS_DUP,
    TS_ENCLOSED,
    TS_OBJECT_SAME_NAME,
    TS_VULN_MAIN,
    _cached_tree,
    _decorator_change,
    _features,
    _git_in,
    _ignored_checkout,
    repository,
)

from openultrasast.cpg import backend as cpg_backend
from openultrasast.hunt import annotations as module

TS_APP = """import * as fs from "fs";

export function readConfig(req: any, res: any): void {
  const name: string = req.query.name;
  const data: string = fs.readFileSync("/var/config/" + name, "utf8");
  res.send(data);
}
"""


PY_CLEAN_DOWNLOAD = """def download(request):
    return "hello"
"""


# ---- the engine tests: the shipped image ----

IMAGE = "openultrasast:dev"


_ROW_BEGIN = "---JOERN-ROW-BEGIN---"


_ROW_END = "---JOERN-ROW-END---"


_IMAGE_DRIVER = """import json
import os
import sys
import time
from pathlib import Path

from openultrasast.hunt.annotations import JOERN
from openultrasast.hunt.producers import Context

mode = sys.argv[4]
if mode == "unresolved":
    # Ask the real engine about a function name the graph does not hold.
    # The span stays the real one, so only the name is wrong; it is what both queries are sent.
    import dataclasses

    from openultrasast.hunt.annotations import asked_subject

    # The row and the cache key both read the subject through `asked_subject`, so this replaces it for both.
    real_asked = asked_subject._asked
    asked_subject._asked = lambda path, line, ctx: dataclasses.replace(real_asked(path, line, ctx), name="no_such_function")
if mode == "fail":
    shim = Path("/tmp/failing-engine")
    shim.mkdir()
    for name in ("joern", "joern-parse", "pysrc2cpg", "jssrc2cpg"):
        binary = shim / name
        binary.write_text(
            "#!/bin/sh\\n"
            'for argument in "$@"; do\\n'
            '  if [ "$argument" = "--help" ]; then\\n'
            "    exit 0\\n"
            "  fi\\n"
            "done\\n"
            "exit 1\\n"
        )
        binary.chmod(0o755)
    os.environ["PATH"] = str(shim) + ":" + os.environ["PATH"]

change = json.loads(sys.argv[1])
root = Path("/case")
if mode == "rows":
    # Several locations over one graph: one shared Context, so the head revision is built once.
    import hashlib

    from openultrasast.hunt import annotations

    context = Context(root, change)
    row = {
        "rows": [JOERN.compute(root, change, path, int(line), context) for path, line in json.loads(sys.argv[2])],
        # The code that ran: an image built before the edit would answer with the old producer. Every module of
        # the producer's package, by file name, so a stale copy of any one of them is seen.
        "_module_sha256": {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(Path(annotations.__file__).parent.glob("*.py"))
        },
    }
else:
    row = JOERN.compute(root, change, sys.argv[2], int(sys.argv[3]), Context(root, change))
if mode == "timeout":
    # Every live process whose command line names java, after a grace long enough for a SIGKILL to
    # land and short enough to see a leak: a leaked census JVM measured on 2026-12-05 lived on for
    # about seven seconds after the row, a leaked query JVM for as long as its query runs.
    def javas():
        found = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit() or int(entry.name) == os.getpid():
                continue
            try:
                state = (entry / "stat").read_text().rsplit(")", 1)[1].split()[0]
                argv = (entry / "cmdline").read_bytes().replace(b"\\0", b" ").decode(errors="replace")
            except (OSError, IndexError):
                continue
            if state != "Z" and "java" in argv:
                found.append(entry.name + " " + argv[:200])
        return found
    deadline = time.monotonic() + 2
    while javas() and time.monotonic() < deadline:
        time.sleep(0.5)
    row["_java_processes"] = javas()
print("---JOERN-ROW-BEGIN---")
print(json.dumps(row, sort_keys=True))
print("---JOERN-ROW-END---")
"""


def _package_sha256():
    """Every module of the producer's package on disk by file name, with its sha256: what the image must hold."""
    package = Path(module.__file__).parent
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(package.glob("*.py"))}


def _shipped_image():
    """The shipped image and its digest, or a skip naming the cause when there is no image to run."""
    try:
        done = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE], capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        pytest.skip(f"no docker daemon to run the shipped image: {error}")
    if done.returncode != 0:
        pytest.skip(f"the {IMAGE} image is absent: {(done.stderr or '').strip()[:160]}")
    return IMAGE, done.stdout.strip()


def _row_from_image(image, digest, root, change, path, line, mode, env=(), options=()):
    """Run the joern producer inside the shipped image against the fixture mounted at /case; return its row.

    `env` items are `NAME=value` set in the container, after the defaults; `options` are more `docker run` options.
    """
    return _payload_from_image(image, digest, root, _IMAGE_DRIVER, [json.dumps(change), path, str(line), mode], env, options)


def _payload_from_image(image, digest, root, driver, arguments, env=(), options=()):
    """Run `driver` (Python source) inside the shipped image with `arguments`, the fixture mounted read-only at /case;
    return the JSON it prints between the row fences."""
    extra = [*options, *(part for item in env for part in ("-e", item))]
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--init",
        "--network",
        "none",
        "--memory",
        "4g",
        "--entrypoint",
        "python",
        "-v",
        f"{root}:/case:ro",
        "-e",
        f"OUSAST_ENGINE_IMAGE_DIGEST={digest}",
        "-e",
        "TMPDIR=/tmp",
        *extra,
        image,
        "-",
        *arguments,
    ]
    done = subprocess.run(command, input=driver, capture_output=True, text=True, timeout=2400, check=False)
    tail = ((done.stdout or "") + (done.stderr or ""))[-2000:]
    assert done.returncode == 0, f"the in-image producer run exited {done.returncode}:\n{tail}"
    assert _ROW_BEGIN in (done.stdout or "") and _ROW_END in (done.stdout or ""), tail
    payload = done.stdout.split(_ROW_BEGIN, 1)[1].split(_ROW_END, 1)[0].strip()
    return json.loads(payload)


@pytest.mark.docker
@pytest.mark.parametrize(
    ("name", "path", "line", "source_text", "sink_text"),
    [
        ("python", "app.py", 4, "request.args", "open("),
        ("typescript", "handler.ts", 3, "req.query", "readFileSync("),
    ],
)
def test_the_shipped_image_yields_a_nonempty_flow(name, path, line, source_text, sink_text, tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP if name == "python" else TS_APP, lines=[[line, line]], name=path)
    row = _row_from_image(image, digest, root, change, path, line, "run")
    flows = row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, row
    assert source_text in flows[0] and sink_text in flows[0]
    assert "sanitized no" in flows[0]
    assert row["provenance.joern.ok"] is True
    assert row["provenance.joern.image_digest"] == digest
    assert row["provenance.joern.bytes_read"] > 0
    assert row["provenance.joern.exit_status"] == 0
    # A JVM takes seconds to start: a time under one second is a failed launch, not a fast one.
    assert row["provenance.joern.startup_seconds"] > 1.0
    assert row["provenance.joern.query_seconds"] > 1.0
    assert isinstance(row["provenance.joern.joern_version"], str) and row["provenance.joern.joern_version"]
    assert isinstance(row["feature.joern.dominance"], list)


@pytest.mark.docker
def test_an_engine_made_to_exit_nonzero_fails_the_annotation_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "fail")
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_build_refused: exit 1 with no output"
    assert row["provenance.joern.exit_status"] == 1
    assert row["feature.joern.flows"] == "engine did not start"
    assert row["feature.joern.dominance"] == "engine did not start"
    assert row["provenance.joern.image_digest"] == digest


@pytest.mark.docker
def test_a_timed_out_engine_leaves_no_jvm_running_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "timeout", env=("OPENULTRASAST_CPG_QUERY_TIMEOUT=3",))
    assert row["provenance.joern.ok"] is False
    assert row["provenance.joern.reason"] == "engine_timeout"
    assert row["feature.joern.flows"] == "engine timed out"
    assert row["feature.joern.dominance"] == "engine timed out"
    assert row["_java_processes"] == [], "a JVM survived the timeout"


@pytest.mark.docker
def test_the_real_engine_asked_about_an_absent_function_fails_the_annotation(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, lines=[[4, 4]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 4, "unresolved")
    assert row["provenance.joern.ok"] is False, row
    assert row["provenance.joern.reason"].endswith("_function_unresolved"), row["provenance.joern.reason"]
    assert row["feature.joern.flows"] == "function not found in graph"
    assert row["feature.joern.dominance"] == "function not found in graph"
    assert row["provenance.joern.bytes_read"] > 0


CLEAN_APP = """def greet(request):
    return "hello"
"""


@pytest.mark.docker
def test_the_real_engine_reads_a_clean_resolved_function_as_no_path(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, CLEAN_APP, lines=[[2, 2]], name="app.py")
    row = _row_from_image(image, digest, root, change, "app.py", 2, "run")
    assert row["provenance.joern.ok"] is True, row
    assert row["feature.joern.flows"] == "no source-to-sink path"
    assert row["feature.joern.dominance"] == []
    assert row["provenance.joern.bytes_read"] > 0


def _image_rows(image, digest, root, change, asks, **kwargs):
    """The rows of `asks` from one run of the shipped image, after proving the image holds the producer on disk."""
    answer = _row_from_image(image, digest, root, change, json.dumps(asks), 0, "rows", **kwargs)
    on_disk = _package_sha256()
    assert answer["_module_sha256"] == on_disk, "the image holds an older producer: rebuild it from HEAD"
    assert len(answer["rows"]) == len(asks)
    return answer["rows"]


@pytest.mark.docker
def test_a_changed_auth_decorator_receives_its_functions_answers_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = _decorator_change(tmp_path)
    assert (root / "app.py").stat().st_size == len(PY_DECORATED.encode("utf-8"))
    decorator, body = _image_rows(image, digest, root, change, [["app.py", 11], ["app.py", 13]])
    # The instrument: the real engine started (a JVM takes seconds), read the tree, and exited 0 for each row.
    for row in (decorator, body):
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
    # The changed `@login_required` line is handed the flow of `download`, its source and its sink at line 14.
    flows = decorator["feature.joern.flows"]
    assert isinstance(flows, list) and flows, decorator
    assert all(" file app.py line 14 method download" in flow for flow in flows), flows
    assert any("request.args" in flow and "send_file(" in flow for flow in flows), flows
    # ... and the dominance answer of `download`: the file operation, its guards, and whether one dominates.
    answers = decorator["feature.joern.dominance"]
    assert isinstance(answers, list) and answers, decorator
    assert any(answer.startswith("operation send_file(") and " file app.py line 14 method download" in answer for answer in answers)
    assert all(answer.splitlines()[-1] in ("guard dominates yes", "guard dominates no") for answer in answers), answers
    # A decorator line and a body line of one function are one subject.
    assert _features(decorator) == _features(body)


TS_NEST = """import * as fs from "fs";

@Controller("files")
export class FilesController {
  @Get(":name")
  @UseGuards(
    AuthGuard,
  )
  read(@Param("name") name: string, @Req() req: any): string {
    return fs.readFileSync("/var/files/" + req.query.name, "utf8");
  }

  @Get("raw")
  @UseGuards(
    (req: any) => fs.readFileSync("/etc/" + req.query.probe, "utf8"),
  )
  raw = (req: any): string => {
    return fs.readFileSync("/var/raw/" + req.query.path, "utf8");
  };
}
"""


@pytest.mark.docker
def test_a_decorated_typescript_method_and_field_receive_their_flows_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, TS_NEST, lines=[[5, 5]], name="files.ts")
    assert (root / "files.ts").stat().st_size == len(TS_NEST.encode("utf-8"))
    # The method `read` (9-11, decorators from line 5) and the field `raw` whose value is an arrow (17-19, decorators
    # from line 13, one of them holding an arrow of its own on line 15): a decorator line and a body line of each.
    asks = [["files.ts", 5], ["files.ts", 10], ["files.ts", 13], ["files.ts", 18]]
    method_decorator, method_body, field_decorator, field_body = rows = _image_rows(image, digest, root, change, asks)
    # The instrument: the real engine started (a JVM takes seconds), read the tree, and exited 0 for each row.
    for row in rows:
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
        assert isinstance(row["feature.joern.dominance"], list), row
    # The changed `@Get` line of the method is handed the method's flow: `req.query.name` into `readFileSync` on line 10.
    flows = method_decorator["feature.joern.flows"]
    assert isinstance(flows, list) and flows, method_decorator
    assert all(" file files.ts line 10 method read" in flow for flow in flows), flows
    assert any("source req.query.name" in flow and "readFileSync(" in flow for flow in flows), flows
    assert _features(method_decorator) == _features(method_body)
    # The field's arrow gets its own flow on line 18, never the flow of the arrow inside its decorator (line 15).
    flows = field_decorator["feature.joern.flows"]
    assert isinstance(flows, list) and flows, field_decorator
    assert all(" file files.ts line 18 " in flow for flow in flows), flows
    assert any("source req.query.path" in flow for flow in flows), flows
    assert not any("req.query.probe" in flow for flow in flows), flows
    assert _features(field_decorator) == _features(field_body)


def _sink_methods(flows):
    """The method each rendered flow's sink line names, read as a whole word: `value` never matches `value1`."""
    return [next(line for line in flow.splitlines() if line.startswith("sink ")).rsplit(" method ", 1)[1] for flow in flows]


def _sink_lines(flows):
    """The `file <path> line <n>` each rendered flow's sink line names."""
    return [
        next(line for line in flow.splitlines() if line.startswith("sink ")).split(" file ", 1)[1].rsplit(" method ", 1)[0]
        for flow in flows
    ]


@pytest.mark.docker
def test_a_getter_and_a_setter_of_one_name_each_receive_their_own_flow_in_the_image(tmp_path):
    # Task 2.8: Joern names the setter `value1`, the source names it `value`. The getter (7-9) and the setter (11-13)
    # of `store.ts` each hold a flow of their own; `enc.ts` puts a setter inside a function really named `value1`.
    # `inner.js` and `literal.ts` put a function, and an object literal's method, of the setter's own name inside the
    # setter: Joern's row of it (`value` 8-8, 9-9) lies on the setter's lines and must not take the setter's place,
    # or the taint query is sent `value`, answers about the getter alone, and the setter reads a clean "no path".
    files = {"store.ts": TS_DECORATED_ACCESSORS, "enc.ts": TS_ENCLOSED, "inner.js": JS_INNER_SAME_NAME, "literal.ts": TS_OBJECT_SAME_NAME}
    asks = [["store.ts", 8], ["store.ts", 12], ["store.ts", 10], ["enc.ts", 10], ["inner.js", 9], ["literal.ts", 10], ["literal.ts", 6]]
    getter, setter, setter_decorator, enclosed, inner, literal, literal_getter = rows = _rows_from_image(tmp_path, files, asks)
    # The instrument: the real engine started (a JVM takes seconds), read the tree, and exited 0 for each row.
    for row in rows:
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
        assert isinstance(row["feature.joern.dominance"], list), row
    # Each asked line receives its own method's flow, and never the other's.
    flows = getter["feature.joern.flows"]
    assert isinstance(flows, list) and flows, getter
    assert set(_sink_lines(flows)) == {"store.ts line 8"} and set(_sink_methods(flows)) == {"value"}, flows
    assert any("source req.query.g " in flow for flow in flows) and not any("req.query.s" in flow for flow in flows), flows
    flows = setter["feature.joern.flows"]
    assert isinstance(flows, list) and flows, setter
    assert set(_sink_lines(flows)) == {"store.ts line 12"} and set(_sink_methods(flows)) == {"value1"}, flows
    assert any("source req.query.s " in flow for flow in flows) and not any("req.query.g" in flow for flow in flows), flows
    # The setter's decorator line is the setter (Joern starts the setter's row there).
    assert _features(setter_decorator) == _features(setter)
    # Asked as `value1`, the engine also answers about the getter inside the function `value1`; only the setter's
    # own flow is kept.
    flows = enclosed["feature.joern.flows"]
    assert isinstance(flows, list) and flows, enclosed
    assert set(_sink_lines(flows)) == {"enc.ts line 10"} and set(_sink_methods(flows)) == {"value1"}, flows
    assert not any("req.query.g" in flow for flow in flows), flows
    # A function, and an object literal's method, of the setter's name written inside it: the setter still receives
    # its own flow, never "no source-to-sink path".
    for row, where in ((inner, "inner.js line 9"), (literal, "literal.ts line 10")):
        flows = row["feature.joern.flows"]
        assert isinstance(flows, list) and flows, row
        assert set(_sink_lines(flows)) == {where} and set(_sink_methods(flows)) == {"value1"}, flows
        assert any("source req.query.s " in flow for flow in flows) and not any("req.query.g" in flow for flow in flows), flows
    flows = literal_getter["feature.joern.flows"]
    assert isinstance(flows, list) and flows, literal_getter
    assert set(_sink_lines(flows)) == {"literal.ts line 6"} and set(_sink_methods(flows)) == {"value"}, flows
    assert not any("req.query.s" in flow for flow in flows), flows


@pytest.mark.docker
def test_a_python_function_and_a_setter_holding_a_function_of_their_own_name_receive_their_own_flow_in_the_image(tmp_path):
    # Python's frontend numbers nothing: the inner `def value()` is a row `value` too, and it ends where the function
    # around it ends (measured in the image, 2026-12-06: outer 5-8, inner 6-8; getter 7-10, setter 11-14, inner
    # 12-14). Each subject resolves by the row that starts on it; the inner row never takes the outer one's place.
    files = {"inner.py": PY_INNER_FUNCTION, "setter.py": PY_INNER_SETTER}
    asks = [["inner.py", 8], ["inner.py", 7], ["setter.py", 14], ["setter.py", 10], ["setter.py", 8], ["setter.py", 13]]
    outer, inner, setter, setter_decorator, getter, setter_inner = rows = _rows_from_image(tmp_path, files, asks)
    # The instrument: the real engine started (a JVM takes seconds), read the tree, and exited 0 for each row.
    for row in rows:
        assert row["provenance.joern.ok"] is True, row
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
        assert isinstance(row["feature.joern.dominance"], list), row
    flows = outer["feature.joern.flows"]
    assert isinstance(flows, list) and flows, outer
    assert set(_sink_lines(flows)) == {"inner.py line 8"} and set(_sink_methods(flows)) == {"value"}, flows
    assert any("source request.args" in flow for flow in flows), flows
    # The inner function holds no sink: a clean answer about it, not the outer function's flow.
    assert inner["feature.joern.flows"] == "no source-to-sink path", inner
    flows = setter["feature.joern.flows"]
    assert isinstance(flows, list) and flows, setter
    assert set(_sink_lines(flows)) == {"setter.py line 14"} and set(_sink_methods(flows)) == {"value"}, flows
    assert all("/s" in flow for flow in flows) and not any('"/g"' in flow for flow in flows), flows
    assert _features(setter_decorator) == _features(setter)
    flows = getter["feature.joern.flows"]
    assert isinstance(flows, list) and flows, getter
    assert set(_sink_lines(flows)) == {"setter.py line 8"}, flows
    assert setter_inner["feature.joern.flows"] == "no source-to-sink path", setter_inner


@pytest.mark.docker
def test_a_commit_that_cannot_be_written_out_says_the_source_could_not_be_read_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, extra={"data/blob.txt": "x" * 200_000}, lines=[[4, 4]], name="app.py")
    # The instrument: the tree is there and readable; what fails is writing the commit out on a TMPDIR of 64 KiB.
    assert (root / "app.py").stat().st_size > 0 and (root / "data" / "blob.txt").stat().st_size == 200_000
    (row,) = _image_rows(
        image, digest, root, change, [["app.py", 4]], env=("TMPDIR=/small",), options=("--tmpfs", "/small:rw,size=64k,mode=1777")
    )
    reason = row["provenance.joern.reason"]
    assert row["provenance.joern.ok"] is False, row
    assert reason.startswith("source_unreadable: the export needs ") and " and /small has " in reason, reason
    assert row["feature.joern.flows"] == "source could not be read"
    assert row["feature.joern.dominance"] == "source could not be read"
    # No engine was pointed at an export that failed, and nothing was read into a graph.
    assert row["provenance.joern.exit_status"] is None and row["provenance.joern.bytes_read"] == 0
    assert row["provenance.joern.image_digest"] == digest


PY_WEBAPP = """import os


def download(request):
    name = request.args.get("name")
    return open(os.path.join("/var/files", name)).read()
"""


def _rows_from_image(tmp_path, files, asks):
    """The joern producer's rows for several locations of one tree, from one run of the shipped image."""
    image, digest = _shipped_image()
    (first, text), *rest = files.items()
    (tmp_path / first).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(tmp_path, text, extra=dict(rest), name=first)
    change["files"] = [{"path": path, "head_lines": [[1, len(body.splitlines())]]} for path, body in files.items()]
    # Prove the instrument reads its input: every asked file is on disk, nonempty, before the image runs.
    for path, _ in asks:
        assert (root / path).stat().st_size > 0, path
    answer = _row_from_image(image, digest, root, change, json.dumps(asks), 0, "rows")
    on_disk = _package_sha256()
    assert answer["_module_sha256"] == on_disk, "the image holds an older producer: rebuild it from HEAD"
    rows = answer["rows"]
    assert len(rows) == len(asks)
    for row in rows:
        assert row["provenance.joern.bytes_read"] > 0, row
        assert row["provenance.joern.exit_status"] == 0, row
    return rows


@pytest.mark.docker
def test_the_real_engine_keeps_twin_files_and_anonymous_spans_apart(tmp_path):
    files = {"dup.ts": TS_DUP, "src/index.ts": TS_CLEAN_MAIN, "packages/x/src/index.ts": TS_VULN_MAIN}
    twin, first, vulnerable = _rows_from_image(tmp_path, files, [["src/index.ts", 2], ["dup.ts", 5], ["dup.ts", 11]])
    assert twin["provenance.joern.ok"] is True, twin
    assert twin["feature.joern.flows"] == "no source-to-sink path"
    assert first["provenance.joern.ok"] is True, first
    assert first["feature.joern.flows"] == "no source-to-sink path"
    assert vulnerable["provenance.joern.ok"] is True, vulnerable
    flows = vulnerable["feature.joern.flows"]
    assert isinstance(flows, list) and flows, vulnerable
    assert all(" file dup.ts line 12 " in flow for flow in flows), flows


@pytest.mark.docker
def test_the_real_engine_keeps_same_tail_files_and_same_names_apart(tmp_path):
    files = {"app.py": PY_CLEAN_DOWNLOAD, "webapp.py": PY_WEBAPP, "views.py": PY_VIEWS}
    clean, first, vulnerable = _rows_from_image(tmp_path, files, [["app.py", 2], ["views.py", 6], ["views.py", 11]])
    assert clean["provenance.joern.ok"] is True, clean
    assert clean["feature.joern.flows"] == "no source-to-sink path"
    assert first["provenance.joern.ok"] is True, first
    assert first["feature.joern.flows"] == "no source-to-sink path"
    assert vulnerable["provenance.joern.ok"] is True, vulnerable
    flows = vulnerable["feature.joern.flows"]
    assert isinstance(flows, list) and flows, vulnerable
    assert all(" file views.py line 12 " in flow for flow in flows), flows


# The cached producer in the image, over a store mounted at /store. Every process the producer starts is
# recorded at `subprocess.Popen`, which both the engine's process edge and `subprocess.run` go through: its name,
# and for a process handed an environment of its own, that environment's names and its LC_ALL. The process edge
# hands Popen its arguments and environment as bytes, so both are decoded here before they are named.
_CACHE_DRIVER = """import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

launched = []
environments = []


class _Recording(subprocess.Popen):
    def __init__(self, args, *rest, **kwargs):
        argv = args if isinstance(args, (list, tuple)) else [args]
        launched.append([os.fsdecode(part) if isinstance(part, bytes) else str(part) for part in argv])
        env = kwargs.get("env")
        if env is not None:
            named = {os.fsdecode(name): os.fsdecode(value) for name, value in env.items()}
            environments.append({"name": Path(launched[-1][0]).name, "LC_ALL": named.get("LC_ALL"), "names": sorted(named)})
        super().__init__(args, *rest, **kwargs)


subprocess.Popen = _Recording

from openultrasast.hunt import annotations
from openultrasast.hunt.annotations import asked_subject
from openultrasast.hunt.producers import Context
from openultrasast.memory import FileStore

mode, runs = sys.argv[4], int(sys.argv[5])
if mode == "unresolved":
    # Ask the real engine about a function name the graph does not hold; the span stays the real one.
    import dataclasses

    # The row and the cache key both read the subject through `asked_subject`, so this replaces it for both.
    real_asked = asked_subject._asked
    asked_subject._asked = lambda path, line, ctx: dataclasses.replace(real_asked(path, line, ctx), name="no_such_function")

change = json.loads(sys.argv[1])
root = Path("/case")
producer = annotations.joern_producer(FileStore(Path("/store")))
rows = []
for _ in range(runs):
    # One producer run each: a fresh Context, so nothing of the run before is reused but the store.
    launched.clear()
    environments.clear()
    row = producer.compute(root, change, sys.argv[2], int(sys.argv[3]), Context(root, change))
    row["_launched"] = [Path(argv[0]).name for argv in launched]
    row["_engine_environments"] = list(environments)
    row["_outer"] = {name: os.environ.get(name) for name in ("LC_ALL", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS")}
    row["_store_files"] = sorted(str(entry.relative_to("/store")) for entry in Path("/store").rglob("*") if entry.is_file())
    rows.append(row)
# Every module of the producer's package, by file name: a stale copy of any one of them is seen.
package = Path(annotations.__file__).parent
digests = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(package.glob("*.py"))}
payload = {"rows": rows, "_module_sha256": digests}
print("---JOERN-ROW-BEGIN---")
print(json.dumps(payload, sort_keys=True))
print("---JOERN-ROW-END---")
"""


def _cached_rows_from_image(image, digest, root, store, change, path, line, mode="plain", runs=1, env=()):
    """`runs` runs of the cached joern producer in one container of the shipped image: the fixture at /case, the store at
    /store, and `env` (`NAME=value` items) set in the container."""
    extra = [part for item in env for part in ("-e", item)]
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--init",
        "--network",
        "none",
        "--memory",
        "4g",
        "--entrypoint",
        "python",
        "-v",
        f"{root}:/case:ro",
        "-v",
        f"{store}:/store",
        "-e",
        f"OUSAST_ENGINE_IMAGE_DIGEST={digest}",
        "-e",
        "TMPDIR=/tmp",
        *extra,
        image,
        "-",
        json.dumps(change),
        path,
        str(line),
        mode,
        str(runs),
    ]
    done = subprocess.run(command, input=_CACHE_DRIVER, capture_output=True, text=True, timeout=2400, check=False)
    tail = ((done.stdout or "") + (done.stderr or ""))[-2000:]
    assert done.returncode == 0, f"the in-image producer run exited {done.returncode}:\n{tail}"
    assert _ROW_BEGIN in (done.stdout or "") and _ROW_END in (done.stdout or ""), tail
    payload = json.loads(done.stdout.split(_ROW_BEGIN, 1)[1].split(_ROW_END, 1)[0].strip())
    on_disk = _package_sha256()
    assert payload["_module_sha256"] == on_disk, "the image holds an older producer: rebuild it from HEAD"
    assert len(payload["rows"]) == runs
    return payload["rows"]


@pytest.mark.docker
def test_a_second_run_in_the_image_starts_no_engine_and_returns_the_same_bytes(tmp_path):
    image, digest = _shipped_image()
    root, change = _cached_tree(tmp_path)
    store = tmp_path / "store"
    store.mkdir()
    assert (root / "app.py").stat().st_size > 0
    (first,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4)
    # The instrument: the first run started the real engine, read the tree and delivered a flow.
    assert "joern" in first["_launched"], first["_launched"]
    assert first["provenance.joern.ok"] is True, first
    assert first["provenance.joern.exit_status"] == 0
    assert first["provenance.joern.bytes_read"] > 0
    assert first["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"], first
    assert first["provenance.joern.cache"] == "stored"
    key = first["provenance.joern.cache_key"]
    assert first["_store_files"] == [f"{module.JOERN_CACHE_PREFIX}/{key}.json"]

    (second,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4)
    assert set(second["_launched"]) <= {"git"}, f"the second run started more than git: {second['_launched']}"
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == key
    assert _features(second) == _features(first)
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0 and second["provenance.joern.query_seconds"] == 0.0
    assert second["provenance.joern.bytes_read"] == (root / "app.py").stat().st_size
    assert second["_store_files"] == first["_store_files"]


@pytest.mark.docker
def test_an_absent_function_asked_twice_in_the_image_is_stored_once_and_starts_no_engine_again(tmp_path):
    # Both producer runs in one container: the second has a fresh Context, so only the store carries over.
    image, digest = _shipped_image()
    root, change = _cached_tree(tmp_path)
    store = tmp_path / "store"
    store.mkdir()
    first, second = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4, mode="unresolved", runs=2)
    # The instrument: the first run started the real engine, read the tree, and the graph lacked the function.
    assert "joern" in first["_launched"], first["_launched"]
    assert first["provenance.joern.ok"] is False, first
    assert first["provenance.joern.reason"] == "dominance_function_unresolved"
    assert first["provenance.joern.exit_status"] == 0
    assert first["provenance.joern.bytes_read"] > 0
    assert first["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
    assert first["provenance.joern.cache"] == "stored"
    key = first["provenance.joern.cache_key"]
    assert first["_store_files"] == [f"{module.JOERN_CACHE_PREFIX}/{key}.json"]

    assert set(second["_launched"]) <= {"git"}, f"the second run started more than git: {second['_launched']}"
    assert second["provenance.joern.cache"] == "hit", second
    assert second["provenance.joern.cache_key"] == key
    assert _features(second) == _features(first)
    assert second["provenance.joern.ok"] is False
    assert second["provenance.joern.reason"] == "dominance_function_unresolved"
    assert second["provenance.joern.exit_status"] is None
    assert second["provenance.joern.startup_seconds"] == 0.0 and second["provenance.joern.query_seconds"] == 0.0
    assert second["_store_files"] == first["_store_files"]


# A function name and a string literal with a non-ASCII letter: under `LC_ALL=C` the JVM read them as ASCII and the
# graph held no `t?l?charger` (debugger, 2026-12-05, run R1: `dominance_function_unresolved`, stored).
PY_ACCENTED = (
    "import os\n\n\n"
    "def t\u00e9l\u00e9charger(request):\n"
    '    name = request.args.get("name")\n'
    '    return open(os.path.join("/var/fichiers-\u00e9", name)).read()\n'
)


_JVM_NOISE = ("_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS")


def _the_engine_ran(row):
    """The run that used the engine: it exited 0, read bytes, and took a JVM's seconds to start."""
    assert "joern" in row["_launched"], row["_launched"]
    assert row["provenance.joern.exit_status"] == 0, row
    assert row["provenance.joern.bytes_read"] > 0, row
    assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"


def _no_engine_ran(row, first):
    """The run that read the store: it started nothing but git and returned the stored row byte for byte."""
    assert set(row["_launched"]) <= {"git"}, f"the second run started more than git: {row['_launched']}"
    assert row["provenance.joern.cache"] == "hit", row
    assert row["provenance.joern.cache_key"] == first["provenance.joern.cache_key"]
    assert _features(row) == _features(first)
    assert row["provenance.joern.exit_status"] is None
    assert row["_store_files"] == first["_store_files"]


@pytest.mark.docker
def test_a_foreign_locale_and_jvm_options_cannot_change_a_stored_answer_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = _cached_tree(tmp_path, text=PY_ACCENTED)
    store = tmp_path / "store"
    store.mkdir()
    assert "t\u00e9l\u00e9charger" in (root / "app.py").read_text(encoding="utf-8")
    noise = ("LC_ALL=C", "_JAVA_OPTIONS=-Dousast.leak=1", "JDK_JAVA_OPTIONS=-Dousast.leak=2", "JAVA_OPTS=-Dousast.leak=3")
    (first,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4, env=noise)
    # The instrument: the noise reached the producer's process, and no engine process was handed any of it.
    assert first["_outer"] == {
        "LC_ALL": "C",
        "_JAVA_OPTIONS": "-Dousast.leak=1",
        "JDK_JAVA_OPTIONS": "-Dousast.leak=2",
        "JAVA_OPTS": "-Dousast.leak=3",
    }
    engines = [launch for launch in first["_engine_environments"] if launch["name"] != "git"]
    assert engines, first["_engine_environments"]
    assert all(launch["LC_ALL"] == "C.UTF-8" and not set(_JVM_NOISE) & set(launch["names"]) for launch in engines), engines
    _the_engine_ran(first)
    assert first["provenance.joern.ok"] is True, first
    flows = first["feature.joern.flows"]
    assert isinstance(flows, list) and flows, first
    assert any("t\u00e9l\u00e9charger" in flow for flow in flows) and any("/var/fichiers-\u00e9" in flow for flow in flows), flows
    assert first["provenance.joern.cache"] == "stored"

    (second,) = _cached_rows_from_image(image, digest, root, store, change, "app.py", 4)
    assert second["_outer"]["LC_ALL"] is None and second["_outer"]["_JAVA_OPTIONS"] is None
    _no_engine_ran(second, first)


@pytest.mark.docker
def test_ignored_files_in_one_checkout_cannot_change_a_stored_answer_in_the_image(tmp_path):
    image, digest = _shipped_image()
    clean, change = _cached_tree(tmp_path)
    ignored = _ignored_checkout(clean, tmp_path / "ignored")
    store = tmp_path / "store"
    store.mkdir()
    # The instrument: the second checkout's working tree is three JavaScript files to one Python file.
    assert len(list((ignored / "gen").glob("*.js"))) == 3 and (ignored / "app.py").stat().st_size > 0
    (first,) = _cached_rows_from_image(image, digest, ignored, store, change, "app.py", 4)
    assert first["_launched"].count("pysrc2cpg") == 1, first["_launched"]
    assert not {"joern-parse", "jssrc2cpg"} & set(first["_launched"]), first["_launched"]
    _the_engine_ran(first)
    assert first["provenance.joern.ok"] is True, first
    assert isinstance(first["feature.joern.flows"], list) and first["feature.joern.flows"], first
    assert first["provenance.joern.cache"] == "stored"

    (second,) = _cached_rows_from_image(image, digest, clean, store, change, "app.py", 4)
    _no_engine_ran(second, first)


# Task 2.7: one repository, two changes to its head, each computed with a Context of its own so that each change's graph
# is built for its own language; and before them the build a caller that declares no language gets.
_MIXED_DRIVER = """import hashlib
import json
import sys
from pathlib import Path

from openultrasast.cpg import backend
from openultrasast.hunt import annotations
from openultrasast.hunt.annotations import JOERN
from openultrasast.hunt.producers import Context

root = Path("/case")
undeclared = backend.JoernBackend().build(root)
census = undeclared.run("census", {}) if undeclared is not None else None
if undeclared is not None and undeclared.cleanup is not None:
    undeclared.cleanup()
rows = [JOERN.compute(root, change, path, line, Context(root, change)) for change, path, line in json.loads(sys.argv[1])]
package = Path(annotations.__file__).parent
payload = {
    "undeclared_graph_files": census.get("file_names") if isinstance(census, dict) else None,
    "rows": rows,
    "_module_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(package.glob("*.py"))},
    "_backend_sha256": hashlib.sha256(Path(backend.__file__).read_bytes()).hexdigest(),
}
print("---JOERN-ROW-BEGIN---")
print(json.dumps(payload, sort_keys=True))
print("---JOERN-ROW-END---")
"""


_JS_HELPERS = {
    "a.ts": "export function a(x: number): number {\n  return x + 1;\n}\n",
    "b.ts": "export function b(x: number): number {\n  return x + 2;\n}\n",
    "c.js": "function c(x) {\n  return x + 3;\n}\nmodule.exports = { c };\n",
    "d.js": "function d(x) {\n  return x + 4;\n}\nmodule.exports = { d };\n",
}


def _python_among_javascript(tmp_path):
    """One Python file among five JavaScript and TypeScript files, and two changes to one head: the Python change touches
    app.py alone, the TypeScript change handler.ts alone. The graph is built for the changed files' language."""
    root = tmp_path / "repo"
    root.mkdir()
    _git_in(root, "init", "-q")
    _git_in(root, "config", "user.name", "Fixture")
    _git_in(root, "config", "user.email", "fixture@example.invalid")
    for name, text in _JS_HELPERS.items():
        (root / name).write_text(text)
    (root / "app.py").write_text("x = 1\n")
    (root / "handler.ts").write_text("export const pending = 1;\n")
    _git_in(root, "add", ".")
    _git_in(root, "commit", "-qm", "c0")
    (root / "app.py").write_text(PY_APP)
    _git_in(root, "commit", "-qam", "c1")
    typescript_base = _git_in(root, "rev-parse", "HEAD")
    (root / "handler.ts").write_text(TS_APP)
    _git_in(root, "commit", "-qam", "head")
    head = _git_in(root, "rev-parse", "HEAD")
    # The Python change's base: the head with app.py as it was before, on a branch of its own.
    branch = _git_in(root, "rev-parse", "--abbrev-ref", "HEAD")
    _git_in(root, "checkout", "-q", "-b", "python-base")
    (root / "app.py").write_text("x = 1\n")
    _git_in(root, "commit", "-qam", "python base")
    python_base = _git_in(root, "rev-parse", "HEAD")
    _git_in(root, "checkout", "-q", branch)
    assert _git_in(root, "rev-parse", "HEAD") == head and _git_in(root, "status", "--porcelain", "--untracked-files=all") == ""

    def change(base, path, lines):
        return dict(id="fixture", repo="fixture/app", kind="ordinary", base=base, head=head, files=[{"path": path, "head_lines": lines}])

    return root, change(python_base, "app.py", [[4, 6]]), change(typescript_base, "handler.ts", [[3, 7]])


@pytest.mark.docker
def test_a_python_file_among_javascript_and_typescript_receives_its_own_flow_in_the_image(tmp_path):
    # Task 2.7. Before it, joern-parse picked its frontend by the tree's majority: the Python change's row failed
    # "source_file_absent_from_graph" with exit 0 and bytes read, every one of them from a JavaScript or TypeScript file.
    image, digest = _shipped_image()
    root, python_change, typescript_change = _python_among_javascript(tmp_path)
    # The instrument and the precondition: the commit holds one Python file to five JavaScript and TypeScript files.
    committed = sorted(_git_in(root, "ls-tree", "-r", "--name-only", "HEAD").splitlines())
    assert committed == ["a.ts", "app.py", "b.ts", "c.js", "d.js", "handler.ts"]
    assert all((root / name).stat().st_size > 0 for name in committed)
    asks = [[python_change, "app.py", 4], [typescript_change, "handler.ts", 3]]
    payload = _payload_from_image(image, digest, root, _MIXED_DRIVER, [json.dumps(asks)])
    assert payload["_module_sha256"] == _package_sha256(), "the image holds an older producer: rebuild it from HEAD"
    backend_on_disk = hashlib.sha256(Path(cpg_backend.__file__).read_bytes()).hexdigest()
    assert payload["_backend_sha256"] == backend_on_disk, "the image holds an older backend: rebuild it from HEAD"
    # A build that declares no language leaves the frontend to joern-parse, which graphs the majority: app.py is absent.
    undeclared = payload["undeclared_graph_files"]
    assert isinstance(undeclared, list) and "handler.ts" in undeclared and "app.py" not in undeclared, undeclared
    python_row, typescript_row = payload["rows"]
    for row in (python_row, typescript_row):
        said = {name: row[f"provenance.joern.{name}"] for name in ("reason", "exit_status", "bytes_read", "startup_seconds")}
        assert row["provenance.joern.ok"] is True, said
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
        assert isinstance(row["feature.joern.dominance"], list), row
    # Each graph read its own language's files: app.py alone, and the five JavaScript and TypeScript files.
    assert python_row["provenance.joern.bytes_read"] == (root / "app.py").stat().st_size, python_row
    scripts = sum((root / name).stat().st_size for name in committed if name != "app.py")
    assert typescript_row["provenance.joern.bytes_read"] == scripts, typescript_row
    flows = python_row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, python_row
    assert all(" file app.py line 6 method download" in flow for flow in flows), flows
    assert any("source request.args" in flow and "sink open(" in flow for flow in flows), flows
    flows = typescript_row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, typescript_row
    assert all(" file handler.ts line 5 method readConfig" in flow for flow in flows), flows
    assert any("source req.query.name" in flow and "readFileSync(" in flow for flow in flows), flows


# Task 2.9: one change, one Context, a Python and a TypeScript row. Before it the producer built one graph per change, for
# the changed files' dominant language, and the row of the other language read "function not found in graph". The
# driver first builds the tree twice through the backend, declared javascript and declared typescript, and reports what
# each census holds: one JavaScript and TypeScript graph serves both. Every process is recorded at `subprocess.Popen`,
# so each row names the builds it started and the export is counted (`git cat-file --batch`, one per export).
_PER_LANGUAGE_DRIVER = """import gc
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

launched = []


class _Recording(subprocess.Popen):
    def __init__(self, args, *rest, **kwargs):
        argv = args if isinstance(args, (list, tuple)) else [args]
        launched.append([os.fsdecode(part) if isinstance(part, bytes) else str(part) for part in argv])
        super().__init__(args, *rest, **kwargs)


subprocess.Popen = _Recording

from openultrasast.cpg import backend
from openultrasast.hunt import annotations
from openultrasast.hunt.annotations import JOERN
from openultrasast.hunt.producers import Context

root = Path("/case")
change, asks = json.loads(sys.argv[1]), json.loads(sys.argv[2])
declared = {}
for language in ("javascript", "typescript"):
    built = backend.JoernBackend().build(root, language=language)
    census = built.run("census", {}) if built is not None else None
    if built is not None and built.cleanup is not None:
        built.cleanup()
    declared[language] = sorted(census.get("file_names") or []) if isinstance(census, dict) else None
launched.clear()
context = Context(root, change)
rows = []
for path, line in asks:
    start = len(launched)
    row = JOERN.compute(root, change, path, int(line), context)
    row["_launched"] = [Path(argv[0]).name for argv in launched[start:]]
    rows.append(row)
exports = sum(1 for argv in launched if "cat-file" in argv and "--batch" in argv)
del context
gc.collect()
scratch = os.environ["TMPDIR"]
left = sorted(name for name in os.listdir(scratch) if name.startswith(("ousast-export-", "ousast-home-", "ousast-cpg-")))
package = Path(annotations.__file__).parent
payload = {
    "declared_graph_files": declared,
    "rows": rows,
    "exports": exports,
    "left_in_tmpdir": left,
    "_module_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(package.glob("*.py"))},
    "_backend_sha256": hashlib.sha256(Path(backend.__file__).read_bytes()).hexdigest(),
}
print("---JOERN-ROW-BEGIN---")
print(json.dumps(payload, sort_keys=True))
print("---JOERN-ROW-END---")
"""


# The JavaScript and TypeScript files of the mixed change: handler.ts holds the flow; the others are one of each kind
# jssrc2cpg reads, so the census shows what one graph holds.
_SCRIPT_FILES = {
    "handler.ts": TS_APP,
    "widget.tsx": 'export function Widget(props: { name: string }) {\n  return <div className="w">{props.name}</div>;\n}\n',
    "badge.jsx": "export function Badge(props) {\n  return <span>{props.label}</span>;\n}\n",
    "c.js": "function c(x) {\n  return x + 3;\n}\nmodule.exports = { c };\n",
}


@pytest.mark.docker
def test_the_python_and_the_typescript_row_of_one_mixed_change_each_receive_their_flow_in_the_image(tmp_path):
    image, digest = _shipped_image()
    root, change = repository(tmp_path, PY_APP, extra=_SCRIPT_FILES, name="app.py")
    change["files"] = [{"path": "app.py", "head_lines": [[4, 6]]}, {"path": "handler.ts", "head_lines": [[3, 7]]}]
    # The instrument and the precondition: one commit changes app.py and every JavaScript and TypeScript file, so one
    # Python file to four of the other frontend (before task 2.9 the change was built as TypeScript).
    changed = sorted(_git_in(root, "diff", "--name-only", change["base"], change["head"]).splitlines())
    assert changed == sorted(["app.py", *_SCRIPT_FILES])
    assert all((root / name).stat().st_size > 0 for name in changed)
    asks = [["app.py", 4], ["handler.ts", 3]]
    payload = _payload_from_image(image, digest, root, _PER_LANGUAGE_DRIVER, [json.dumps(change), json.dumps(asks)])
    assert payload["_module_sha256"] == _package_sha256(), "the image holds an older producer: rebuild it from HEAD"
    backend_on_disk = hashlib.sha256(Path(cpg_backend.__file__).read_bytes()).hexdigest()
    assert payload["_backend_sha256"] == backend_on_disk, "the image holds an older backend: rebuild it from HEAD"
    python_row, typescript_row = payload["rows"]
    for row in (python_row, typescript_row):
        said = {name: row[f"provenance.joern.{name}"] for name in ("reason", "exit_status", "bytes_read", "startup_seconds")}
        assert row["provenance.joern.reason"] is None, said
        assert row["provenance.joern.ok"] is True, said
        assert row["provenance.joern.exit_status"] == 0, row
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, row
        assert isinstance(row["feature.joern.dominance"], list), row
    # One graph serves JavaScript and TypeScript: declared either way, the build holds the same four files.
    scripts = sorted(_SCRIPT_FILES)
    assert payload["declared_graph_files"] == {"javascript": scripts, "typescript": scripts}, payload["declared_graph_files"]
    # One build per language, each started by the first row of its language, over one export of the commit.
    assert python_row["_launched"].count("pysrc2cpg") == 1, python_row["_launched"]
    assert not {"joern-parse", "jssrc2cpg"} & set(python_row["_launched"]), python_row["_launched"]
    assert typescript_row["_launched"].count("jssrc2cpg") == 1, typescript_row["_launched"]
    assert not {"joern-parse", "pysrc2cpg"} & set(typescript_row["_launched"]), typescript_row["_launched"]
    assert payload["exports"] == 1, payload["exports"]
    # Each row's bytes are its own graph's: app.py alone, and the four JavaScript and TypeScript files.
    assert python_row["provenance.joern.bytes_read"] == (root / "app.py").stat().st_size, python_row
    assert typescript_row["provenance.joern.bytes_read"] == sum((root / name).stat().st_size for name in scripts), typescript_row
    assert python_row["provenance.joern.bytes_read"] != typescript_row["provenance.joern.bytes_read"]
    flows = python_row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, python_row
    assert all(" file app.py line 6 method download" in flow for flow in flows), flows
    assert any("source request.args" in flow and "sink open(" in flow for flow in flows), flows
    flows = typescript_row["feature.joern.flows"]
    assert isinstance(flows, list) and flows, typescript_row
    assert all(" file handler.ts line 5 method readConfig" in flow for flow in flows), flows
    assert any("source req.query.name" in flow and "readFileSync(" in flow for flow in flows), flows
    # Both sessions and the export went with the change.
    assert payload["left_in_tmpdir"] == [], payload["left_in_tmpdir"]


# ---- task 4.4 (a): route-handler parameters as taint sources, and the access-control names of the diagnosis ----
#
# design.md Amendment 18: in the taint question the parameters of a route handler the graph recognises count as
# sources; call depth stays 0; the parameters of any other function do not. One graph of three Python files answers
# every row below, so the engine runs once for the module.

# Shaped like open-notebook's `create_source` (api/routers/sources.py): the request data arrives as one `Depends`
# parameter, the upload is saved by a callee that holds the `open`, and the handler's own sink is the cleanup unlink.
PY_FASTAPI_ROUTES = """import os
from typing import Optional

from fastapi import APIRouter, Depends, FastAPI, File, Form, UploadFile

router = APIRouter()
app = FastAPI()


def parse_source_form_data(type: str = Form(...), file: Optional[UploadFile] = File(None)):
    return type, file


async def save_uploaded_file(upload_file: UploadFile) -> str:
    file_path = os.path.join("/srv/uploads", upload_file.filename)
    with open(file_path, "wb") as handle:
        handle.write(await upload_file.read())
    return file_path


@router.post("/sources")
async def create_source(form_data: tuple = Depends(parse_source_form_data)):
    source_type, upload_file = form_data
    file_path = await save_uploaded_file(upload_file)
    if source_type != "upload":
        os.unlink(file_path)
    return {"file_path": file_path}


@app.get("/files/{name}")
def read_file(name: str):
    return open(os.path.join("/srv/files", name)).read()
"""

# Shaped like changedetection's `static_content` (a route defined inside the app factory, its path parameters filtered
# by `re.sub` and served by `send_from_directory`), with a blueprint route under a second decorator, a route whose
# parameter reaches no sink, a plain helper, and a function decorated by an object that is no web framework.
PY_FLASK_ROUTES = r"""import os
import re

from flask import Blueprint, Flask, send_from_directory

app = Flask(__name__)
files = Blueprint("files", __name__)
datastore_path = "/datastore"


def login_required(view):
    return view


def changedetection_app():
    @app.route("/static/<string:group>/<string:filename>", methods=["GET"])
    def static_content(group, filename):
        group = re.sub(r"[^\w.-]+", "", group.lower())
        filename = re.sub(r"[^\w.-]+", "", filename.lower())
        if group == "screenshot":
            return send_from_directory(os.path.join(datastore_path, filename), "last-screenshot.png")
        return send_from_directory(f"static/{group}", path=filename)

    return app


@files.route("/attachments/<name>")
@login_required
def attachment(name):
    return open(os.path.join("/srv/attachments", name)).read()


@app.route("/hello/<name>")
def hello(name):
    banner = open("/etc/motd").read()
    return banner + " hello " + name


def read_text(path):
    return open(path).read()


class Registry:
    def get(self, key):
        return lambda view: view


registry = Registry()


@registry.get("cached")
def cached(path):
    return open(path).read()
"""

# Lookups shaped like langflow's SQLModel `session.get`/`session.exec` and openniw's asyncpg `fetchrow`; they are not
# access-control operations (design.md Amendment 19) and serve here as plain functions of the fixture.
PY_LOOKUPS = """from sqlmodel import select

from .models import Flow


def get_flow_by_id_or_endpoint_name(session, flow_id: str):
    flow = session.get(Flow, flow_id)
    if flow is None:
        flow = session.exec(select(Flow).where(Flow.endpoint_name == flow_id)).first()
    return flow


async def get_job(db, job_id: str):
    return await db.fetchrow("select * from jobs where id=$1", job_id)
"""

_ROUTE_TREE = {
    "api/routers/sources.py": PY_FASTAPI_ROUTES,
    "changedetectionio/flask_app.py": PY_FLASK_ROUTES,
    "api/helpers.py": PY_LOOKUPS,
}

# Each asked function and a line of its body.
_ROUTE_ASKS = {
    "create_source": ("api/routers/sources.py", 24),
    "read_file": ("api/routers/sources.py", 32),
    "static_content": ("changedetectionio/flask_app.py", 18),
    "attachment": ("changedetectionio/flask_app.py", 30),
    "hello": ("changedetectionio/flask_app.py", 35),
    "read_text": ("changedetectionio/flask_app.py", 40),
    "cached": ("changedetectionio/flask_app.py", 53),
    "get_flow_by_id_or_endpoint_name": ("api/helpers.py", 7),
    "get_job": ("api/helpers.py", 14),
}

# The files of this change, under the installed package: the image must hold each as it is on disk. The producer's own
# modules are edited by other parts of task 4.4 at the same time, so they are not compared here.
_ROUTE_FILES = (
    "cpg/queries/taint.sc",
    "ruleset/semantic/python.toml",
    "ruleset/obligations/python.toml",
    "ruleset/frameworks.toml",
    "semantic/facts.py",
    "model/specs.py",
    "model/taint.py",
    "hunt/annotations/shared.py",
)

_ROUTE_DRIVER = """import hashlib
import json
import sys
from pathlib import Path

import openultrasast
from openultrasast.hunt.annotations import JOERN
from openultrasast.hunt.producers import Context

change = json.loads(sys.argv[1])
root = Path("/case")
context = Context(root, change)
package = Path(openultrasast.__file__).parent
payload = {
    "rows": [JOERN.compute(root, change, path, int(line), context) for path, line in json.loads(sys.argv[2])],
    "_sha256": {name: hashlib.sha256((package / name).read_bytes()).hexdigest() for name in json.loads(sys.argv[3])},
}
print("---JOERN-ROW-BEGIN---")
print(json.dumps(payload, sort_keys=True))
print("---JOERN-ROW-END---")
"""


def _route_files_on_disk():
    """The sha256 of each file of this change where the host's interpreter loads the package."""
    package = Path(module.__file__).parents[2]
    return {name: hashlib.sha256((package / name).read_bytes()).hexdigest() for name in _ROUTE_FILES}


@pytest.fixture(scope="module")
def route_rows(tmp_path_factory):
    """The joern producer's row for each function of `_ROUTE_ASKS`, from one run of the shipped image over one graph."""
    image, digest = _shipped_image()
    tmp_path = tmp_path_factory.mktemp("routes")
    (first, text), *rest = _ROUTE_TREE.items()
    (tmp_path / first).parent.mkdir(parents=True, exist_ok=True)
    root, change = repository(tmp_path, text, extra=dict(rest), name=first)
    change["files"] = [{"path": path, "head_lines": [[1, len(body.splitlines())]]} for path, body in _ROUTE_TREE.items()]
    # The instrument reads its input: every file is on disk as written, before the image runs.
    for path, body in _ROUTE_TREE.items():
        assert (root / path).stat().st_size == len(body.encode("utf-8")), path
    asks = [list(ask) for ask in _ROUTE_ASKS.values()]
    payload = _payload_from_image(image, digest, root, _ROUTE_DRIVER, [json.dumps(change), json.dumps(asks), json.dumps(_ROUTE_FILES)])
    assert payload["_sha256"] == _route_files_on_disk(), "the image holds older route or spec files: rebuild it"
    assert len(payload["rows"]) == len(asks)
    return dict(zip(_ROUTE_ASKS, payload["rows"], strict=True)), sum(len(body.encode("utf-8")) for body in _ROUTE_TREE.values())


def _route_flows(route_rows, name):
    rows, _ = route_rows
    return rows[name]["feature.joern.flows"]


@pytest.mark.docker
def test_the_route_rows_ran_the_engine_over_the_whole_tree_in_the_image(route_rows):
    rows, tree_bytes = route_rows
    for name, row in rows.items():
        said = {part: row[f"provenance.joern.{part}"] for part in ("reason", "exit_status", "bytes_read", "startup_seconds")}
        assert row["provenance.joern.ok"] is True, (name, said)
        assert row["provenance.joern.exit_status"] == 0, (name, said)
        # One Python graph of the three files answers every row.
        assert row["provenance.joern.bytes_read"] == tree_bytes, (name, said)
        assert row["provenance.joern.startup_seconds"] > 1.0, "a JVM takes seconds to start: this was no launch"
        assert row["provenance.joern.query_seconds"] > 1.0, (name, said)
        assert isinstance(row["feature.joern.dominance"], list), (name, row)


@pytest.mark.docker
def test_a_fastapi_path_parameter_reaching_open_is_a_flow_in_the_image(route_rows):
    flows = _route_flows(route_rows, "read_file")
    assert isinstance(flows, list) and flows, flows
    assert all(" file api/routers/sources.py line 32 method read_file" in flow for flow in flows), flows
    assert any(flow.startswith("source name kind route\n") and "sink open(" in flow for flow in flows), flows


@pytest.mark.docker
def test_a_flask_route_parameter_reaching_send_from_directory_is_a_flow_in_the_image(route_rows):
    flows = _route_flows(route_rows, "static_content")
    assert isinstance(flows, list) and flows, flows
    assert all(" file changedetectionio/flask_app.py line " in flow and " method static_content" in flow for flow in flows), flows
    assert all("sink send_from_directory(" in flow for flow in flows), flows
    assert any(flow.startswith("source filename kind route\n") for flow in flows), flows


@pytest.mark.docker
def test_a_blueprint_route_under_a_second_decorator_is_a_route_in_the_image(route_rows):
    flows = _route_flows(route_rows, "attachment")
    assert isinstance(flows, list) and flows, flows
    assert all(" file changedetectionio/flask_app.py line 30 method attachment" in flow for flow in flows), flows
    assert any(flow.startswith("source name kind route\n") and "sink open(" in flow for flow in flows), flows


@pytest.mark.docker
def test_an_upload_parameter_shaped_like_open_notebook_reaches_only_the_handlers_own_sink_in_the_image(route_rows):
    # Call depth 0: the `open` of the upload is in the callee `save_uploaded_file` and is never credited to the
    # handler. What the handler holds is its own cleanup `os.unlink(file_path)` on line 26.
    flows = _route_flows(route_rows, "create_source")
    assert isinstance(flows, list) and flows, flows
    assert all(" file api/routers/sources.py line 26 method create_source" in flow for flow in flows), flows
    assert any(flow.startswith("source form_data kind route\n") and "sink os.unlink(" in flow for flow in flows), flows
    assert not any("sink open(" in flow for flow in flows), flows


@pytest.mark.docker
@pytest.mark.parametrize("name", ["read_text", "cached"])
def test_a_plain_helper_and_a_function_under_a_decorator_of_no_framework_stay_without_a_flow_in_the_image(route_rows, name):
    assert _route_flows(route_rows, name) == "no source-to-sink path"


@pytest.mark.docker
def test_a_route_parameter_that_reaches_no_sink_stays_without_a_flow_in_the_image(route_rows):
    # `hello` holds a sink, `open("/etc/motd")`, and a route parameter; the parameter never reaches the sink.
    assert _route_flows(route_rows, "hello") == "no source-to-sink path"

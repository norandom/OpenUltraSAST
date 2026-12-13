"""E0, the delivery check (tasks.md 4.1): both producers over a frozen fixture book, a scripted engine, no model call.

The fixture book holds the composition the loader demands (five access-control and five path examples, at least three
per language) in two local repositories, and two ordinary changes. The engine is scripted at the process edge and starts
a real stand-in process for every invocation, so the run's own count of engine processes is exercised; the prover is
scripted too. No key is set, nothing reaches the network, and nothing of this working tree is read but the code.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from hunt_annotations_fixtures import _CENSUS, _INVENTORY, _flow_at, _method, _ScriptedEngine
from test_hunt_book import toml_value, write_population

from benchmarks.driver import e0, e0_change, e0_report, image_stamp
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt import book
from openultrasast.hunt.annotations import engine_edge, trace_producer
from openultrasast.hunt.prover import Coverage, ProverResult

PY_AC = """from flask import Flask

app = Flask(__name__)


@app.route("/jobs/<job_id>")
def handler(job_id):
    job = db.get(job_id)
    return job.to_json()
"""
PY_AC_FIX_DECORATOR = PY_AC.replace("def handler", "@login_required\ndef handler")
PY_AC_FIX_BODY = PY_AC.replace(
    "    return job.to_json()", "    if job.owner != current_user.id:\n        abort(403)\n    return job.to_json()"
)
PY_PATH = """import os


def handler(request):
    name = request.args.get("name")
    return open(os.path.join("/var/files", name)).read()
"""
PY_PATH_FIX = PY_PATH.replace('os.path.join("/var/files", name)', 'safe_join("/var/files", name)')
TS = """import * as fs from "fs";

export function handler(req: any, res: any): void {
  const name: string = req.query.name;
  res.send(fs.readFileSync("/var/config/" + name, "utf8"));
}
"""
TS_AC_FIX = TS.replace("  const name", "  if (!req.user) {\n    return;\n  }\n  const name")
TS_PATH_FIX = TS.replace("req.query.name;", "basename(req.query.name);")
PY_UTIL = "def helper(value):\n    return value.strip()\n"
TS_UTIL = "export function helper(value: string): string {\n  return value.trim();\n}\n"

# (case, family, language, path, vulnerable text, fixing text, the labelled function's lines at the head)
PY_CASES = (
    ("ac-py-decorator", "access_control", "python", "ac_decorator.py", PY_AC, PY_AC_FIX_DECORATOR, [7, 9]),
    ("ac-py-body", "access_control", "python", "ac_body.py", PY_AC, PY_AC_FIX_BODY, [7, 9]),
    ("ac-py-unresolved", "access_control", "python", "ac_unresolved.py", PY_AC, PY_AC_FIX_BODY, [7, 9]),
    ("path-py", "path", "python", "path_one.py", PY_PATH, PY_PATH_FIX, [4, 6]),
)
TS_CASES = (
    ("ac-ts-one", "access_control", "typescript", "src/ac_one.ts", TS, TS_AC_FIX, [3, 6]),
    ("ac-ts-two", "access_control", "typescript", "src/ac_two.ts", TS, TS_AC_FIX, [3, 6]),
    ("path-ts-one", "path", "typescript", "src/path_one.ts", TS, TS_PATH_FIX, [3, 6]),
    ("path-ts-two", "path", "typescript", "src/path_two.ts", TS, TS_PATH_FIX, [3, 6]),
    ("path-ts-three", "path", "typescript", "src/path_three.ts", TS, TS_PATH_FIX, [3, 6]),
    ("path-ts-four", "path", "typescript", "src/path_four.ts", TS, TS_PATH_FIX, [3, 6]),
)
ALL_FILES = [case[3] for case in (*PY_CASES, *TS_CASES)] + ["util.py", "src/util.ts"]


def _operation(path, line):
    """A dominance answer's operation row inside the asked function, as `dominance.sc` prints it."""
    return {
        "operation": "db.get(job_id)",
        "opLine": str(line),
        "opMethod": "handler",
        "opFile": path,
        "viaCall": "",
        "viaLine": "",
        "viaFile": "",
        "dominatingGuards": [],
    }


DOMINANCE = {
    "ac_decorator.py": [_operation("ac_decorator.py", 8)],
    "ac_body.py": [_operation("ac_body.py", 8)],
    "src/ac_one.ts": [_operation("src/ac_one.ts", 4)],
    "src/ac_two.ts": [_operation("src/ac_two.ts", 4)],
    # A path example with a dominance answer and no flow: present, and it does not cover a path example.
    "src/path_three.ts": [_operation("src/path_three.ts", 5)],
    "src/util.ts": [_operation("src/util.ts", 2)],
}
FLOWS = {
    "path_one.py": [_flow_at("path_one.py", 6, "handler")],
    "src/path_one.ts": [_flow_at("src/path_one.ts", 5, "handler")],
    "src/path_two.ts": [_flow_at("src/path_two.ts", 5, "handler")],
    # An ordinary change that receives a flow (Amendment 19: E0 counts them beside path coverage).
    "src/util.ts": [_flow_at("src/util.ts", 2, "helper")],
}
# The fixing revisions: the TypeScript fix (`basename(...)`) cuts the flow, the Python fix (`safe_join`, a sanitizer
# the question does not model) leaves it, so one covered path example's fix still flows and two do not.
CUTS_THE_FLOW = "basename("
PROGRAMS = ("joern", "joern-parse", "pysrc2cpg", "jssrc2cpg", "jssrc2cpg.sh")


class BookEngine(_ScriptedEngine):
    """The engine of the fixture book, answering per asked file; each invocation also starts a real stand-in process
    named as the engine's own program, so the run's process count sees what a real engine would start."""

    def __init__(self, stubs, *, unresolved=("ac_unresolved.py",), exit_on=()):
        super().__init__(census={**_CENSUS, "files": str(len(ALL_FILES)), "file_names": ALL_FILES})
        self.stubs, self.unresolved, self.exit_on = stubs, set(unresolved), set(exit_on)
        self.invocations = 0
        self.cut = set()

    def _built(self, parts):
        """A build: which files of FLOWS the tree it is handed holds with their flow cut (the source as built)."""
        roots = [Path(part) for part in parts[1:] if not part.startswith("-") and Path(part).is_dir()]
        if not roots:
            return
        included = [path for path in ALL_FILES if (roots[0] / path).is_file()]
        self.census = {**_CENSUS, "files": str(len(included)), "file_names": included}
        texts = {path: (roots[0] / path).read_text() for path in FLOWS if (roots[0] / path).is_file()}
        self.cut = {path for path, text in texts.items() if CUTS_THE_FLOW in text}

    def __call__(self, command, **kwargs):
        parts = [str(part) for part in command]
        self.invocations += 1
        stand_in = self.stubs / Path(parts[0]).name
        if stand_in.is_file():
            subprocess.run([str(stand_in)], check=True)
        params = dict(part.split("=", 1) for part in parts if "=" in part and not part.startswith("-"))
        script = next((part.rsplit("/", 1)[-1] for part in parts if part.endswith(".sc")), "")
        if not script:
            self._built(parts)
        asked = params.get("file", "")
        if script == "dominance.sc":
            if asked in self.exit_on:
                return subprocess.CompletedProcess(command, 1, "", "")
            name = "other" if asked in self.unresolved else params.get("function", "")
            context = [{"kind": "context_summary"}, _method(asked, name, 1, 99)]
            return self._fenced(command, [*DOMINANCE.get(asked, []), *context])
        if script == "taint.sc":
            return self._fenced(command, [*([] if asked in self.cut else FLOWS.get(asked, [])), _INVENTORY])
        return super().__call__(command, **kwargs)


TRACE = {
    "entry_kind": "route",
    "boundary": "http",
    "access": "public",
    "parameters": ["job_id"],
    "hops": [{"function": "handler", "call_line": None, "guards_before_call": []}],
    "operation_kind": "read",
    "fact_id": "db.get",
    "operation_line": 8,
    "arguments": [],
    "requires": ["authenticated"],
    "dominating": [],
    "missing": "authenticated",
}


def scripted_prover(root, change, ctx):
    """A trace for the two Python access-control handlers, a degradation naming one other file, nothing elsewhere."""
    paths = {file["path"] for file in change.get("files", [])}
    traces = tuple(TRACE for path in sorted(paths) if path in ("ac_decorator.py", "ac_body.py"))
    degradations = tuple({"path": path, "reason": "framework_unrecognised"} for path in sorted(paths) if path == "ac_unresolved.py")
    return ProverResult((), Coverage({}, {}, 0, 0, 0, 0, 0, {}), degradations, traces)


def _git(root, *args):
    done = subprocess.run(["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True, text=True)
    return done.stdout.strip()


def _commit(root, path, text, message):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text)
    _git(root, "add", path)
    _git(root, "commit", "-qm", message)
    return _git(root, "rev-parse", "HEAD")


def repository(clone, origin, cases, util_path, util_text, util_line):
    """A clone holding, per case, a vulnerable commit and its fix (base = the fix, head = its parent, as the book
    orients them), and one ordinary change of a helper; its origin names the repository."""
    clone.mkdir(parents=True)
    _git(clone, "init", "-q")
    _git(clone, "config", "user.name", "Fixture")
    _git(clone, "config", "user.email", "fixture@example.invalid")
    _commit(clone, util_path, util_text, "base")
    changes = []
    for case, family, language, path, vulnerable, fixed, lines in cases:
        head = _commit(clone, path, vulnerable, f"{case} vulnerable")
        base = _commit(clone, path, fixed, f"{case} fix")
        changes.append(
            {
                "kind": "vulnerability",
                "case_id": case,
                "base": base,
                "head": head,
                "files": [{"path": path, "head_lines": [lines]}],
                "path": path,
                "function": "handler",
                "function_lines": lines,
                "family": family,
                "cwe": "CWE-22" if family == "path" else "CWE-639",
                "language": language,
                "method": "fix_site",
                "label_source": "fixture",
            }
        )
    parent = _git(clone, "rev-parse", "HEAD")
    head = _commit(clone, util_path, util_text.replace("strip()", "strip().lower()").replace("trim()", "trim().toLowerCase()"), "ordinary")
    changes.append(
        {
            "kind": "ordinary",
            "case_id": f"ordinary-{util_path}",
            "base": parent,
            "head": head,
            "method": "first_parent",
            "files": [{"path": util_path, "head_lines": [[util_line, util_line]]}],
        }
    )
    _git(clone, "remote", "add", "origin", origin)
    return changes


def write_book(path, rows):
    lines = ['status = "draft"', 'pool = "book"', ""]
    for identity, url, changes in rows:
        lines += ["[[repository]]", f"id = {toml_value(identity)}", f"repository = {toml_value(identity)}", f"url = {toml_value(url)}"]
        lines += ['ai_sign = "fixture"', "changes = ["]
        lines += ["  { " + ", ".join(f"{key} = {toml_value(value)}" for key, value in sorted(change.items())) + " }," for change in changes]
        lines += ["]", ""]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


@pytest.fixture
def fixture_book(tmp_path, monkeypatch):
    """A frozen fixture book, its clones, the guard's sources, a stamped image, and the scripted engine and prover."""
    project = tmp_path / "project"
    write_population(project)
    repos = tmp_path / "repos"
    python_changes = repository(repos / "Owner__Py", "https://example.invalid/owner/py.git", PY_CASES, "util.py", PY_UTIL, 2)
    ts_changes = repository(repos / "Owner__Ts", "https://example.invalid/owner/ts.git", TS_CASES, "src/util.ts", TS_UTIL, 2)
    manifest = write_book(
        project / "benchmarks/driver/book/book.toml",
        [
            ("Owner/Py", "https://example.invalid/owner/py.git", python_changes),
            ("Owner/Ts", "https://example.invalid/owner/ts.git", ts_changes),
        ],
    )
    book.freeze(manifest, book.freeze_record_path(manifest), project, date="2026-12-07", approval="fixture")
    write_reports(project)
    stamped = tmp_path / "image"
    stamped.mkdir()
    (stamped / "engine.jar").write_bytes(b"the engine")
    # The engine's launchers and the JDK lie under the stamped root, as /opt/joern-cli and /opt/java/openjdk do.
    stubs = stamped / "joern-cli"
    for name in PROGRAMS:
        stub(stubs / name)
    stub(stamped / "jdk" / "bin" / "java")
    package, driver = installed_code(stamped, tmp_path / "driver")
    build = {"TASK_BASE_TAG": "base", "TASK_BASE_DIGEST": ""}
    stamp = image_stamp.write_stamp(tmp_path / "stamp.json", [stamped], build, driver=[driver])
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("JAVA_HOME", str(stamped / "jdk"))
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.setenv("OPENULTRASAST_JOERN_PROBE", "on")
    monkeypatch.setenv("OUSAST_ENGINE_IMAGE_DIGEST", stamp["digest"])
    monkeypatch.setenv("OUSAST_BOOK_REPOS", str(repos))
    for name in ("DEEPSEEK_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(trace_producer, "prove_change", scripted_prover)
    engine = BookEngine(stubs)
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    # The code that runs is this checkout's, not a stamped image's: the fixture names the stamped code in its place.
    monkeypatch.setattr(e0, "running_code", lambda: [package / "__init__.py", driver / "__init__.py"])
    return {
        "manifest": manifest,
        "project": project,
        "repos": repos,
        "stamp": stamp,
        "stamp_path": tmp_path / "stamp.json",
        "engine": engine,
        "stubs": stubs,
        "tmp": tmp_path,
    }


def installed_code(stamped, driver):
    """The package installed in the stamped environment (its module, dist-info and RECORD) and the driver's directory,
    as `pip install .` and the Dockerfile lay them out: the code digest's roots, apart from the engine digest."""
    site = stamped / "lib" / "python3.12" / "site-packages"  # the stamped root stands for /venv as well
    (site / "openultrasast").mkdir(parents=True)
    (site / "openultrasast" / "__init__.py").write_text("PACKAGE = 1\n")
    (site / "openultrasast-1.0.dist-info").mkdir()
    record = "openultrasast/__init__.py,sha256=x,12\nopenultrasast-1.0.dist-info/RECORD,,\n"
    (site / "openultrasast-1.0.dist-info" / "RECORD").write_text(record)
    driver.mkdir()
    (driver / "__init__.py").write_text("")
    (driver / "e0.py").write_text("RUN = 1\n")
    return site / "openultrasast", driver


def stub(path):
    """An executable that does nothing, standing in for one of the engine's programs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return path


MEASUREMENT_REPORT = "benchmarks/measurements/2026-01-01-fixture"


def write_reports(project):
    """The guard's other two sources beside the pilot pool: a report's accepted repositories and its notes."""
    report = project / MEASUREMENT_REPORT
    report.mkdir(parents=True)
    (report / "accepted_repos.json").write_text('["Owner/Accepted"]\n')
    (report / "NOTES.md").write_text("Measured on https://github.com/Owner/Noted.\n")


def run_e0(fixture, out_name="out", store_name="store", expect=0):
    out = fixture["tmp"] / out_name
    argv = [str(fixture["manifest"]), "--store", str(fixture["tmp"] / store_name), "--out", str(out)]
    assert e0.main([*argv, "--image-stamp", str(fixture["stamp_path"])]) == expect
    record = json.loads((out / "e0-record.json").read_text())
    return record, (out / "e0-report.md").read_text(), out


def by_case(record):
    return {entry["case_id"]: entry for entry in record["changes"]}


def _table_rows(report, heading):
    """The rows of the first table under `heading`, each a mapping of its header to its cells."""
    lines = report.split(f"\n{heading}\n", 1)[1].splitlines()
    table = [line for line in lines[: next(i for i, line in enumerate(lines) if line.startswith("## "))] if line.startswith("|")]
    header = [cell.strip() for cell in table[0].strip("|").split("|")]
    return [dict(zip(header, (cell.strip() for cell in line.strip("|").split("|")), strict=True)) for line in table[2:]]


def test_the_report_shows_every_field(fixture_book, capsys):
    record, report, out = run_e0(fixture_book)
    assert record["experiment"] == "E0"
    # The book: its digest is the frozen one, and every change was measured.
    assert record["book"]["digest"] == book.book_digest(fixture_book["manifest"])
    assert record["book"]["frozen_at"] == "2026-12-07"
    assert (record["book"]["vulnerable"], record["book"]["ordinary"]) == (10, 2)
    assert record["guard"]["reserved_identities_read"] >= 1
    assert record["guard"]["sources"] == dict.fromkeys(e0.GUARD_SOURCES, 1)
    assert record["exit_status"] == 0
    assert record["image"]["stamp_digest"] == fixture_book["stamp"]["digest"]
    # The code digest (the package and the driver) is written beside it and is no part of the Joern cache key.
    assert record["image"]["code_digest"] == fixture_book["stamp"]["code_digest"] != fixture_book["stamp"]["digest"]
    assert record["image"]["code"]["files"] == 4 and record["image"]["code"]["package"] == "openultrasast"
    assert all(row["joern"]["image_digest"] == fixture_book["stamp"]["digest"] for entry in record["changes"] for row in entry["rows"])
    # Where the engine the run starts was found, every path resolved under the stamped root.
    engine_paths = record["image"]["engine"]
    assert set(engine_paths) == {"joern", "joern-parse", "jssrc2cpg", "pysrc2cpg", "java", "JAVA_HOME"}
    assert engine_paths["java"] == str(fixture_book["tmp"] / "image" / "jdk" / "bin" / "java")
    assert all(Path(path).is_relative_to(fixture_book["tmp"] / "image") for path in engine_paths.values())
    assert record["api_keys"]["set"] == []
    assert "DEEPSEEK_API_KEY" in record["api_keys"]["checked"] and "OPENROUTER_API_KEY" in record["api_keys"]["checked"]
    assert all("failure" not in entry for entry in record["changes"])
    summary = record["summary"]

    # Readiness, one verdict per family: four of five covered by any annotation, or not ready (requirement 5.4,
    # Amendment 16). The counts per producer stay beside it, counts and not verdicts.
    readiness = summary["readiness"]
    ac, path = readiness["access_control"], readiness["path"]
    assert (ac["covered"], ac["examples"], ac["not_measured"], ac["ready"]) == (4, 5, 0, True)
    assert (path["covered"], path["examples"], path["not_measured"], path["ready"]) == (3, 5, 0, False)
    assert ac["by_producer"] == {"trace": 2, "joern": 4} and path["by_producer"] == {"joern": 3}
    assert all(isinstance(count, int) for found in readiness.values() for count in found["by_producer"].values())
    # Path: a Joern answer with a dominance answer and no flow is present, counted apart, and covers nothing.
    assert path["dominance_only"] == 1 and "dominance_only" not in ac
    # The examples and causes that keep a family not ready (requirement 5.5), with each producer's annotation.
    held = {item["case_id"]: item for item in path["not_covered"]}
    assert set(held) == {"path-ts-three", "path-ts-four"}
    assert (held["path-ts-three"]["joern"]["state"], held["path-ts-three"]["joern"]["covered"]) == ("present", False)
    assert held["path-ts-four"]["joern"]["state"] == "empty"
    assert [item["case_id"] for item in ac["not_covered"]] == ["ac-py-unresolved"]
    assert {item["trace"]["state"] for item in ac["not_covered"]} == {"failed"}

    # Per family and language (requirement 5.2).
    python_ac = summary["by_family_language"]["access_control"]["python"]
    assert python_ac["examples"] == 3
    assert python_ac["joern"] == {"present": 2, "empty": 0, "failed": 1, "masked": 0}
    assert python_ac["trace"] == {"present": 2, "empty": 0, "failed": 1, "masked": 0}
    assert python_ac["covered"] == 2
    ts_path = summary["by_family_language"]["path"]["typescript"]
    # The state rule is unchanged (a dominance answer is present); coverage of a path example needs a flow.
    assert ts_path["joern"] == {"present": 3, "empty": 1, "failed": 0, "masked": 0}
    assert ts_path["covered"] == 2 and summary["by_family_language"]["path"]["python"]["covered"] == 1

    # The causes for the rest, grouped by the recorded reason; empty apart from failed (Amendments 11, 15).
    joern_causes = {(item["state"], item["statement"], item["reason"]): item["cases"] for item in summary["causes"]["joern"]}
    assert joern_causes[("failed", "function not found in graph", "dominance_function_unresolved")] == ["ac-py-unresolved"]
    assert joern_causes[("empty", "no source-to-sink path; dominance: none", None)] == ["path-ts-four"]
    assert joern_causes[("present", "no source-to-sink flow reaches the function", None)] == ["path-ts-three"]
    trace_causes = {(item["state"], item["statement"]): item["cases"] for item in summary["causes"]["trace"]}
    # The scripted prover's "framework_unrecognised" for ac-py-unresolved is only what it failed to find: the trace
    # producer states "to be read" (design.md Amendment 21; it stated "no entry recognised" before).
    assert not [key for key in trace_causes if key[1] in ("no entry recognised", "operation not recognised")]
    assert "ac-py-unresolved" in trace_causes[("failed", "to be read")]
    assert "ac-ts-one" in trace_causes[("failed", "to be read")]

    # Each access-control example states whether the labelled function's guard is a decorator (Amendment 11).
    cases = by_case(record)
    assert cases["path-ts-three"]["labelled"]["joern"] == {"state": "present", "statement": None, "reason": None, "covered": False}
    assert cases["path-ts-one"]["labelled"]["joern"]["covered"] is True
    assert cases["ac-py-decorator"]["decorators"]["guard_is_decorator"] == "yes"
    assert cases["ac-py-decorator"]["decorators"]["decorators_at_head"] == ['@app.route("/jobs/<job_id>")']
    assert cases["ac-py-decorator"]["decorators"]["decorators_at_fix"] == ['@app.route("/jobs/<job_id>")', "@login_required"]
    assert cases["ac-py-body"]["decorators"]["guard_is_decorator"] == "no"
    assert cases["ac-ts-one"]["decorators"]["guard_is_decorator"] == "no"
    assert "how" in cases["ac-py-body"]["decorators"]
    assert all("decorators" not in entry for entry in record["changes"] if entry.get("family") != "access_control")

    # The ordinary examples with an annotation (requirement 5.3).
    assert summary["ordinary"]["examples"] == 2
    assert summary["ordinary"]["joern"]["with_present"] == 1
    assert summary["ordinary"]["trace"]["with_present"] == 0

    # The instrument per row: bytes read and exit status for every row, and the cache state (requirement 5.6).
    rows = [row for entry in record["changes"] for row in entry["rows"]]
    assert rows and all(row["joern"]["bytes_read"] > 0 and row["trace"]["bytes_read"] > 0 for row in rows)
    assert all(row["joern"]["exit_status"] == 0 for row in rows)
    assert all(row["joern"]["cache"] == "stored" for row in rows)
    assert summary["cache"] == {"stored": len(rows)} and summary["rows_not_stored"] == 0

    # Producer times with the engine's start-up counted once per session, apart from the query time (5.6).
    sessions = [session for entry in record["changes"] for session in entry["sessions"]]
    assert len(sessions) == 12 and all(session["started"] for session in sessions)
    assert all(session["startup_seconds"] >= 0 and session["query_seconds"] >= 0 for session in sessions)
    assert {session["build_language"] for session in sessions} == {"python", "javascript"}
    assert all("trace_seconds" in entry["times"] and "checkout_seconds" in entry["times"] for entry in record["changes"])
    # A JVM takes seconds to start: every scripted session is named as one to read before its rows are believed, the
    # three sessions of the fixing-revision check of the covered path examples among them (Amendment 19).
    assert len(summary["sessions_under_a_second"]) == 15 and "ac-py-body (python)" in summary["sessions_under_a_second"]
    assert "path-py (fixing revision) (python)" in summary["sessions_under_a_second"]
    assert "engine sessions started in under one second: 15" in report
    assert f"measurement evidence: current census contract {CENSUS_CONTRACT_VERSION}" in report
    assert (
        "| case | build language | status | rows | from the store | started | input proof | proof bytes | source bytes | "
        "graph bytes | questions started | questions answered | start-up s | query s | exit | cause of its rows |"
    ) in report
    assert "| fresh success |" in report and "| governed failure |" in report

    # The engine processes this run started, by program: a build and its queries per session.
    assert record["engine_processes"]["total"] == fixture_book["engine"].invocations > 0
    assert set(record["engine_processes"]["by_program"]) <= set(PROGRAMS)

    # The annotation bytes, per change and over the run, and the rows themselves, one table file per change.
    assert len(summary["annotation_digest"]) == 64
    # A case id is a file name with every character but a word character, a dot or a dash written as "_".
    assert sorted(path.name for path in (out / "rows").iterdir()) == sorted(f"{case.replace('/', '_')}.jsonl" for case in cases)

    for heading in (
        "## Readiness",
        "## Vulnerable examples by family and language",
        "## Vulnerable examples",
        "## Causes",
        "## Ordinary examples",
        "## Producer times",
        "## Joern cache",
        "## Rows",
    ):
        assert heading in report
    assert record["book"]["digest"] in report and fixture_book["stamp"]["digest"] in report
    assert f"code digest (the package and the driver, not in the Joern cache key): {fixture_book['stamp']['code_digest']}" in report
    assert "not ready" in report and "ac-py-unresolved" in report

    # The readiness section: per family the verdict, covered by any annotation n of m, the counts per producer, and
    # for path the dominance-only count; then what holds each family that is not ready.
    families = {row["family"]: row for row in _table_rows(report, "## Readiness")}
    assert families["access_control"] == {
        "family": "access_control",
        "covered by any annotation": "4 of 5",
        "readiness": "ready",
        "trace covers": "2 of 5",
        "joern covers": "4 of 5",
        "joern dominance only": "-",
        "covered, fix still flows": "-",
    }
    assert families["path"] == {
        "family": "path",
        "covered by any annotation": "3 of 5",
        "readiness": "not ready",
        "trace covers": "-",
        "joern covers": "3 of 5",
        "joern dominance only": "1",
        "covered, fix still flows": "1 of 3",
    }
    assert (
        "- path: not ready, held by path-ts-three (typescript: joern present: no source-to-sink flow reaches the function); "
        "path-ts-four (typescript: joern empty: no source-to-sink path; dominance: none)"
    ) in report
    # The per-example table states which producer(s) cover each example.
    covered_by = {row["case"]: row["covered by"] for row in _table_rows(report, "## Vulnerable examples")}
    assert covered_by == {
        "ac-py-decorator": "trace, joern",
        "ac-py-body": "trace, joern",
        "ac-py-unresolved": "none",
        "path-py": "joern",
        "ac-ts-one": "joern",
        "ac-ts-two": "joern",
        "path-ts-one": "joern",
        "path-ts-two": "joern",
        "path-ts-three": "none",
        "path-ts-four": "none",
    }
    # The command prints one line per family, the verdict last.
    printed = capsys.readouterr().out.splitlines()
    assert "access_control: 4 of 5 covered by any annotation (trace 2, joern 4); ready" in printed
    assert "path: 3 of 5 covered by any annotation (joern 3, dominance only 1, fix still flows 1 of 3); not ready" in printed
    assert "ordinary changes that received a flow: 1 of 2 (ordinary-src/util.ts)" in printed


def test_a_second_run_starts_no_engine_when_its_only_failure_is_a_stored_function_not_found(fixture_book):
    """The fixture's one failure is "function not found in graph", the engine's own answer, which is stored: so run 2
    starts no engine at all. A failure that is not stored (exit status, memory, timeout) is rebuilt in run 2
    (`test_driver_e0_reading.test_a_second_run_rebuilds_only_the_failed_session_and_compares_equal`)."""
    first, _, first_out = run_e0(fixture_book, "first")
    invocations = fixture_book["engine"].invocations
    second, report, second_out = run_e0(fixture_book, "second")
    assert first["engine_processes"]["total"] > 0
    assert second["engine_processes"]["total"] == 0 and fixture_book["engine"].invocations == invocations
    assert second["summary"]["cache"] == {"hit": sum(len(entry["rows"]) for entry in second["changes"])}
    assert not any(session["started"] for entry in second["changes"] for session in entry["sessions"])
    assert "| cache reuse |" in report and "| none | 0 | 0 | 0 | 0 | 0 |" in report
    assert second["summary"]["annotation_digest"] == first["summary"]["annotation_digest"]
    # The digest covers each row's success flag and reason code; both runs carry them, a failure with its reason.
    for out in (first_out, second_out):
        rows = [json.loads(line) for path in sorted((out / "rows").iterdir()) for line in path.read_text().splitlines()[1:]]
        assert rows and all(isinstance(row[f"provenance.{p}.ok"], bool) for row in rows for p in ("trace", "joern"))
        assert any(row["provenance.joern.ok"] is False and row["provenance.joern.reason"] for row in rows)
    for case in by_case(first):
        name = f"{case.replace('/', '_')}.jsonl"
        assert (first_out / "rows" / name).read_bytes().count(b"\n") == (second_out / "rows" / name).read_bytes().count(b"\n")
        assert by_case(first)[case]["annotation_digest"] == by_case(second)[case]["annotation_digest"]
    assert "engine processes started: 0" in report


def test_a_failure_off_the_stored_list_is_counted_not_stored_and_grouped_by_its_reason(fixture_book, monkeypatch):
    engine = BookEngine(fixture_book["stubs"], exit_on=("src/ac_two.ts",))
    monkeypatch.setattr(engine_edge, "_engine_call", engine)
    record, report, _ = run_e0(fixture_book)
    summary = record["summary"]
    assert summary["rows_not_stored"] == 1
    joern_causes = {(item["state"], item["statement"], item["reason"]): item["cases"] for item in summary["causes"]["joern"]}
    assert joern_causes[("failed", "engine did not start", "engine_exit_1")] == ["ac-ts-two"]
    (row,) = by_case(record)["ac-ts-two"]["rows"]
    # A failed row still shows the bytes the engine read and the exit status that failed it.
    assert row["joern"]["exit_status"] == 1 and row["joern"]["bytes_read"] > 0 and row["joern"]["state"] == "failed"
    assert summary["readiness"]["access_control"]["by_producer"]["joern"] == 3
    assert summary["readiness"]["access_control"]["covered"] == 3 and summary["readiness"]["access_control"]["ready"] is False


@pytest.mark.parametrize("name", ["DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"])
def test_a_key_in_the_environment_refuses_the_run_before_anything(fixture_book, monkeypatch, capsys, name):
    monkeypatch.setenv(name, "sk-not-a-real-key")
    out = fixture_book["tmp"] / "out"
    argv = [str(fixture_book["manifest"]), "--store", str(fixture_book["tmp"] / "store"), "--out", str(out)]
    assert e0.main([*argv, "--image-stamp", str(fixture_book["stamp_path"])]) == 2
    error = capsys.readouterr().err
    assert name in error and "sk-not-a-real-key" not in error
    assert not out.exists() and fixture_book["engine"].invocations == 0


def test_an_empty_key_is_unset_for_the_run(fixture_book, monkeypatch):
    """docker-compose passes both keys as empty strings; an empty key is no key, and the run removes it."""
    monkeypatch.setenv("DEEPSEEK_API_KEY", "")
    record, _, _ = run_e0(fixture_book)
    assert record["api_keys"]["set"] == [] and "DEEPSEEK_API_KEY" in record["api_keys"]["removed_empty"]
    assert "DEEPSEEK_API_KEY" not in os.environ


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda fixture, monkeypatch: monkeypatch.setenv("OUSAST_ENGINE_IMAGE_DIGEST", "ab" * 32), "does not match the image stamp"),
        (lambda fixture, monkeypatch: monkeypatch.delenv("OUSAST_ENGINE_IMAGE_DIGEST"), "OUSAST_ENGINE_IMAGE_DIGEST is not set"),
        (lambda fixture, monkeypatch: fixture["stamp_path"].unlink(), "no image stamp"),
        (lambda fixture, monkeypatch: fixture["manifest"].write_text(fixture["manifest"].read_text() + "\n"), "another series"),
        (lambda fixture, monkeypatch: book.freeze_record_path(fixture["manifest"]).unlink(), "is not frozen"),
        (lambda fixture, monkeypatch: blind_guard(fixture["project"]), "the reserved-repository guard read no identity"),
        (lambda fixture, monkeypatch: monkeypatch.setenv("OUSAST_BOOK_REPOS", str(fixture["tmp"] / "nowhere")), "no clone of Owner/Py"),
        (lambda fixture, monkeypatch: monkeypatch.delenv("OUSAST_BOOK_REPOS"), "OUSAST_BOOK_REPOS must name"),
        (
            lambda fixture, monkeypatch: monkeypatch.setattr(e0, "running_code", lambda: [fixture["tmp"] / "src" / "openultrasast"]),
            "is not under the stamped roots",
        ),
    ],
    ids=["digest", "no-digest", "no-stamp", "edited-book", "not-frozen", "blind-guard", "no-clone", "no-repos", "unstamped-code"],
)
def test_the_run_is_refused_before_any_checkout(fixture_book, monkeypatch, capsys, change, message):
    change(fixture_book, monkeypatch)
    out = fixture_book["tmp"] / "out"
    argv = [str(fixture_book["manifest"]), "--store", str(fixture_book["tmp"] / "store"), "--out", str(out)]
    assert e0.main([*argv, "--image-stamp", str(fixture_book["stamp_path"])]) == 2
    assert message in capsys.readouterr().err
    assert not out.exists() and fixture_book["engine"].invocations == 0


def blind_guard(project):
    """Every source of the guard present and readable, and none naming a repository."""
    (project / "benchmarks/valid/pilot/pool-valid.toml").write_text("")
    (project / MEASUREMENT_REPORT / "accepted_repos.json").write_text("[]\n")
    (project / MEASUREMENT_REPORT / "NOTES.md").write_text("No repository named here.\n")


def _elsewhere(fixture, monkeypatch, name):
    """A program of the engine found first on PATH, from a directory outside the stamped roots."""
    found = stub(fixture["tmp"] / "elsewhere" / name)
    monkeypatch.setenv("PATH", f"{found.parent}{os.pathsep}{os.environ['PATH']}")


def _java_elsewhere(fixture, monkeypatch):
    """No JAVA_HOME, and the first java on PATH outside the stamped roots: the launchers start that one."""
    monkeypatch.delenv("JAVA_HOME")
    _elsewhere(fixture, monkeypatch, "java")


def _unreadable(path, monkeypatch):
    access = os.access

    def refuse_target(candidate, mode):
        return False if Path(candidate) == path and mode == os.R_OK else access(candidate, mode)

    monkeypatch.setattr(os, "access", refuse_target)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda fixture, monkeypatch: _elsewhere(fixture, monkeypatch, "joern"), "the engine's joern"),
        (lambda fixture, monkeypatch: _elsewhere(fixture, monkeypatch, "joern-parse"), "the engine's joern-parse"),
        (lambda fixture, monkeypatch: _elsewhere(fixture, monkeypatch, "jssrc2cpg"), "the engine's jssrc2cpg"),
        (lambda fixture, monkeypatch: _elsewhere(fixture, monkeypatch, "pysrc2cpg"), "the engine's pysrc2cpg"),
        (_java_elsewhere, "the engine's java"),
        (lambda fixture, monkeypatch: monkeypatch.setenv("JAVA_HOME", str(stub(fixture["tmp"] / "jdk/bin/java").parents[1])), "JAVA_HOME"),
        (lambda fixture, monkeypatch: monkeypatch.setenv("PYTHONPATH", str(fixture["tmp"] / "src")), "PYTHONPATH is set"),
        (lambda fixture, monkeypatch: monkeypatch.setenv("PATH", "/nonexistent"), "no joern on PATH"),
        (
            lambda fixture, monkeypatch: (fixture["project"] / "benchmarks/valid/pilot/pool-valid.toml").unlink(),
            "benchmarks/valid/pilot/pool-valid.toml is absent",
        ),
        (
            lambda fixture, monkeypatch: (fixture["project"] / MEASUREMENT_REPORT / "accepted_repos.json").unlink(),
            "benchmarks/measurements/*/accepted_repos.json is absent",
        ),
        (
            lambda fixture, monkeypatch: (fixture["project"] / MEASUREMENT_REPORT / "NOTES.md").unlink(),
            "benchmarks/measurements/*/NOTES.md is absent",
        ),
        (
            lambda fixture, monkeypatch: _unreadable(fixture["project"] / MEASUREMENT_REPORT / "NOTES.md", monkeypatch),
            "cannot read its sources",
        ),
    ],
    ids=[
        "joern",
        "joern-parse",
        "js-frontend",
        "python-frontend",
        "java-on-path",
        "java-home",
        "pythonpath",
        "no-engine",
        "no-pilot",
        "no-accepted-repos",
        "no-notes",
        "unreadable-notes",
    ],
)
def test_an_engine_off_the_stamped_roots_or_a_guard_source_absent_refuses_the_run(fixture_book, monkeypatch, capsys, change, message):
    change(fixture_book, monkeypatch)
    out = fixture_book["tmp"] / "out"
    argv = [str(fixture_book["manifest"]), "--store", str(fixture_book["tmp"] / "store"), "--out", str(out)]
    assert e0.main([*argv, "--image-stamp", str(fixture_book["stamp_path"])]) == 2
    assert message in capsys.readouterr().err
    assert not out.exists() and fixture_book["engine"].invocations == 0


def test_the_engine_is_located_as_the_backend_and_its_launchers_locate_it(tmp_path):
    """`shutil.which` on PATH for each program, resolved through links; java from JAVA_HOME when its bin/java is
    executable (the launchers' get_java_cmd), otherwise the first java on PATH."""
    root = tmp_path / "opt"
    joern = stub(root / "joern-cli" / "joern")
    (root / "joern-cli" / "jssrc2cpg").symlink_to("jssrc2cpg.sh")
    stub(root / "joern-cli" / "jssrc2cpg.sh")
    java = stub(root / "jdk" / "bin" / "java")
    linked = tmp_path / "bin"
    linked.mkdir()
    (linked / "joern").symlink_to(joern)  # a link from outside into the root runs the root's file
    stamp = {"roots": [str(root)]}
    environ = {"PATH": f"{linked}{os.pathsep}{root / 'joern-cli'}", "JAVA_HOME": str(root / "jdk")}
    found = image_stamp.verify_engine(stamp, ("joern", "jssrc2cpg"), environ)
    assert found == {
        "joern": str(joern),
        "jssrc2cpg": str(root / "joern-cli" / "jssrc2cpg.sh"),
        "java": str(java),
        "JAVA_HOME": str(root / "jdk"),
    }
    # A JAVA_HOME without an executable bin/java is passed over by the launchers, and the java on PATH is started.
    elsewhere = stub(tmp_path / "other" / "java")
    with pytest.raises(image_stamp.StampRefused, match="java"):
        image_stamp.verify_engine({"roots": [str(root)]}, ("joern",), {"PATH": f"{root / 'joern-cli'}{os.pathsep}{elsewhere.parent}"})
    # An empty PYTHONPATH adds nothing to the path, as an empty key is no key.
    assert image_stamp.verify_engine(stamp, ("joern",), {**environ, "PYTHONPATH": ""})["joern"] == str(joern)


@pytest.mark.parametrize(("case", "affected"), [("path-ts-four", "path"), ("ordinary-util.py", None)])
def test_a_change_not_measured_is_not_read_as_a_measurement(fixture_book, monkeypatch, capsys, case, affected):
    """A run with a change it could not measure writes its record and report, says "not measured" for the family and
    producer it touches, and exits with its own code: neither 0 (measured) nor 2 (refused before start)."""
    computed = e0_change.compute_rows

    def failing(root, change, producers):
        if change["case_id"] == case:
            raise RuntimeError("a walk that raised")
        return computed(root, change, producers)

    monkeypatch.setattr(e0_change, "compute_rows", failing)
    record, report, _ = run_e0(fixture_book, expect=e0.NOT_MEASURED_EXIT)
    assert e0.NOT_MEASURED_EXIT not in (0, 1, 2)
    assert record["exit_status"] == e0.NOT_MEASURED_EXIT and record["summary"]["unmeasured_changes"] == [case]
    printed = capsys.readouterr().out
    assert f"exits {e0.NOT_MEASURED_EXIT}" in report
    for family, found in record["summary"]["readiness"].items():
        line = next(line for line in printed.splitlines() if line.startswith(f"{family}: "))
        if family == affected:
            assert found["ready"] is None and found["not_measured"] == 1
            assert line.endswith("; not measured (1 of 5 changes not measured)")
            assert f"| {family} | {found['covered']} of 5 | not measured (1 of 5 changes not measured) |" in report
            assert f"- {family}: not measured (1 of 5 changes not measured), held by" in report
        else:
            assert found["not_measured"] == 0 and line.endswith(("; ready", "; not ready")) and "not measured" not in line


def _entry(case, family, trace, joern, **extra):
    """A vulnerable entry as `measure_change` writes it, each producer given as (state, covered)."""
    labelled = {
        name: {"state": state, "statement": None, "reason": None, "covered": covered}
        for name, (state, covered) in (("trace", trace), ("joern", joern))
    }
    return {"kind": "vulnerability", "case_id": case, "family": family, "language": "python", "labelled": labelled, **extra}


PRESENT, NO_FLOW, FAILED = ("present", True), ("present", False), ("failed", False)


def test_a_family_is_ready_when_any_annotation_covers_four_of_its_five_examples():
    """Neither producer alone covers four, together they do: the family is ready (Amendment 16); the counts per
    producer are kept beside the verdict and are no verdict of their own."""
    entries = [
        _entry("a1", "access_control", PRESENT, FAILED),
        _entry("a2", "access_control", PRESENT, FAILED),
        _entry("a3", "access_control", FAILED, PRESENT),
        _entry("a4", "access_control", FAILED, PRESENT),
        _entry("a5", "access_control", FAILED, FAILED),
        _entry("p1", "path", FAILED, PRESENT),
        _entry("p2", "path", FAILED, PRESENT),
        _entry("p3", "path", FAILED, PRESENT),
        _entry("p4", "path", FAILED, NO_FLOW),
        _entry("p5", "path", FAILED, NO_FLOW),
    ]
    found = e0_report.readiness(entries)
    assert (found["access_control"]["covered"], found["access_control"]["ready"]) == (4, True)
    assert found["access_control"]["by_producer"] == {"trace": 2, "joern": 2}
    assert [item["case_id"] for item in found["access_control"]["not_covered"]] == ["a5"]
    # Path: two examples whose Joern annotation is present without a flow are dominance only and do not cover.
    assert (found["path"]["covered"], found["path"]["ready"], found["path"]["dominance_only"]) == (3, False, 2)
    assert found["path"]["by_producer"] == {"joern": 3}
    assert [item["case_id"] for item in found["path"]["not_covered"]] == ["p4", "p5"]
    # A change not measured carries over to the family's verdict.
    unmeasured = [*entries[:4], _entry("a5", "access_control", FAILED, FAILED, failure="RuntimeError: x")]
    family = e0_report.readiness(unmeasured)["access_control"]
    assert (family["ready"], family["not_measured"]) == (None, 1)
    assert e0_report.verdict(family) == "not measured (1 of 5 changes not measured)"


def test_the_annotation_digest_holds_the_success_flags_and_reason_codes_and_nothing_of_the_instrument():
    row = {
        "path": "app.py",
        "line": 4,
        "feature.trace.trace": [],
        "feature.joern.flows": ["source x\nsink y"],
        "feature.joern.dominance": [],
        "provenance.trace.ok": True,
        "provenance.trace.reason": None,
        "provenance.joern.ok": True,
        "provenance.joern.reason": None,
        "provenance.joern.bytes_read": 10,
        "provenance.joern.exit_status": 0,
        "provenance.joern.query_seconds": 1.5,
        "provenance.joern.cache": "stored",
    }
    digest = e0_change.annotation_digest([row])
    for name, value in (("provenance.trace.ok", False), ("provenance.joern.ok", False), ("provenance.joern.reason", "engine_exit_1")):
        assert e0_change.annotation_digest([{**row, name: value}]) != digest, name
    instrument = {
        "provenance.joern.bytes_read": 99,
        "provenance.joern.exit_status": 1,
        "provenance.joern.query_seconds": 9.0,
        "provenance.joern.cache": "hit",
    }
    assert e0_change.annotation_digest([{**row, **instrument}]) == digest
    # The reason's code counts, the words and paths after its first colon do not.
    failed = {**row, "provenance.joern.ok": False, "provenance.joern.reason": "engine_exit_1: /tmp/a"}
    assert e0_change.annotation_digest([failed]) == e0_change.annotation_digest(
        [{**failed, "provenance.joern.reason": "engine_exit_1: /tmp/b"}]
    )


def test_a_missing_revision_refuses_the_run_before_any_checkout(fixture_book, capsys):
    clone = fixture_book["repos"] / "Owner__Ts"
    # A clone that lost the last ordinary commit: the ordinary change's head is no longer in it.
    _git(clone, "reset", "-q", "--hard", "HEAD~1")
    _git(clone, "reflog", "expire", "--expire=now", "--all")
    _git(clone, "gc", "-q", "--prune=now")
    out = fixture_book["tmp"] / "out"
    argv = [str(fixture_book["manifest"]), "--store", str(fixture_book["tmp"] / "store"), "--out", str(out)]
    assert e0.main([*argv, "--image-stamp", str(fixture_book["stamp_path"])]) == 2
    assert "revisions missing from the clone of Owner/Ts" in capsys.readouterr().err
    assert fixture_book["engine"].invocations == 0


def test_a_reserved_repository_refuses_the_run(fixture_book, capsys):
    pilot = fixture_book["project"] / "benchmarks/valid/pilot/pool-valid.toml"
    pilot.write_text(
        pilot.read_text() + '\n[[repository]]\nid = "Owner/Py"\nrepository = "Owner/Py"\nurl = "https://github.com/Owner/Py.git"\n'
    )
    out = fixture_book["tmp"] / "out"
    argv = [str(fixture_book["manifest"]), "--store", str(fixture_book["tmp"] / "store"), "--out", str(out)]
    assert e0.main([*argv, "--image-stamp", str(fixture_book["stamp_path"])]) == 2
    assert "refusing book repository Owner/Py" in capsys.readouterr().err
    assert not out.exists()


def test_the_process_count_sees_engine_programs_and_others_apart(tmp_path):
    joern = tmp_path / "joern"
    joern.write_text("#!/bin/sh\nexit 0\n")
    joern.chmod(0o755)
    with e0_change.counting_processes() as counted:
        subprocess.run([str(joern), "--script", "x.sc"], check=True)
        subprocess.run(["git", "--version"], check=True, capture_output=True)
    subprocess.run([str(joern)], check=True)  # after the count: not counted
    assert counted == {"joern": 1, "git": 1}
    assert e0_change.engine_processes(counted) == {"joern": 1}
    assert e0_change.is_engine("jssrc2cpg.sh") and e0_change.is_engine("pysrc2cpg") and not e0_change.is_engine("git")


def test_importing_e0_loads_no_model_client(assert_cold_import):
    """E0 makes no model call and never imports a path that needs a key (requirement 5.1, 8.5)."""
    assert_cold_import(
        "import sys; sys.path.insert(0, '.'); import benchmarks.driver.e0\n"
        "loaded = [m for m in sys.modules if m.split('.')[0] in ('dspy', 'litellm', 'openai', 'anthropic') or m in "
        "('openultrasast.model.endpoint', 'openultrasast.tool_hunter', 'openultrasast.provider.openrouter', "
        "'openultrasast.hunt.program', 'openultrasast.hunt.runner', 'openultrasast.budget')]\n"
        "assert not loaded, loaded"
    )


def test_the_module_sizes_stay_under_the_cap():
    names = (
        "e0.py",
        "e0_change.py",
        "e0_compare.py",
        "e0_compare_rows.py",
        "e0_fix.py",
        "e0_markdown.py",
        "e0_operations.py",
        "e0_record.py",
    )
    for name in (*names, "e0_report.py", "image_stamp.py"):
        lines = (Path(e0.__file__).parent / name).read_text().splitlines()
        assert len(lines) <= 400, name


def test_e0_is_run_as_a_module():
    """The command line of the docstring: `python -m benchmarks.driver.e0 --help` from the project root."""
    done = subprocess.run([sys.executable, "-m", "benchmarks.driver.e0", "--help"], capture_output=True, text=True, check=False)
    assert done.returncode == 0 and "--store" in done.stdout and "OUSAST_BOOK_REPOS" in done.stdout


def test_a_joern_row_that_does_not_carry_the_image_digest_is_failed():
    """Design, requirement 2.6: E0 refuses a Joern result that does not carry the image's digest."""
    row = {
        "path": "app.py",
        "line": 4,
        "label": 1,
        "feature.joern.flows": ["source x\nsink y"],
        "feature.joern.dominance": [],
        "provenance.joern.ok": True,
        "provenance.joern.reason": None,
        "provenance.joern.bytes_read": 10,
        "provenance.joern.image_digest": "sha256:" + "ab" * 32,
    }
    assert e0_change.carrying_image([row], "ab" * 32) == [row]
    (refused,) = e0_change.carrying_image([row], "cd" * 32)
    assert refused["provenance.joern.ok"] is False
    assert refused["provenance.joern.reason"] == "image_digest_not_carried: sha256:" + "ab" * 32
    (unset,) = e0_change.carrying_image([{**row, "provenance.joern.image_digest": None}], "ab" * 32)
    assert unset["provenance.joern.reason"] == "image_digest_not_carried: none"
    # A row the joern producer did not fill carries nothing to refuse.
    masked = {"path": "app.py", "line": 4}
    assert e0_change.carrying_image([masked], "ab" * 32) == [masked]


def test_the_clone_layout_is_the_one_the_book_fetch_writes(fixture_book, monkeypatch, capsys):
    """E0 reads the clones where `python -m openultrasast.hunt.book fetch` puts them: the book's own fetch finds the
    fixture's clones and clones nothing (git may use only local files here, so a clone it tried would fail)."""
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")
    report = book.fetch(fixture_book["manifest"], fixture_book["repos"], fixture_book["project"])
    assert sorted(report["repositories"]) == ["Owner/Py", "Owner/Ts"]
    changes = book.load_book(fixture_book["manifest"], fixture_book["project"])
    found = e0.clones(changes, fixture_book["repos"])
    assert found == {"Owner/Py": fixture_book["repos"] / "Owner__Py", "Owner/Ts": fixture_book["repos"] / "Owner__Ts"}


def test_a_guard_whose_sources_are_absent_refuses_the_run(fixture_book, monkeypatch, capsys):
    """In the image the guard's module (benchmarks/unseen) is not copied: E0 says to mount it, it does not crash."""

    def absent(root):
        raise ModuleNotFoundError("No module named 'benchmarks.unseen'")

    monkeypatch.setattr(e0, "report_repositories", absent)
    code = e0.main(
        [
            str(fixture_book["manifest"]),
            "--store",
            str(fixture_book["tmp"] / "store"),
            "--out",
            str(fixture_book["tmp"] / "out"),
            "--image-stamp",
            str(fixture_book["stamp_path"]),
        ]
    )
    assert code == 2
    assert "the reserved-repository guard cannot run" in capsys.readouterr().err
    assert not (fixture_book["tmp"] / "out").exists() and fixture_book["engine"].invocations == 0


def test_an_error_after_the_run_started_is_not_reported_as_a_refusal(fixture_book, monkeypatch):
    """Only the checks before the first checkout refuse; a fault in the summary is a crash with its traceback."""

    def broken(entries):
        raise ValueError("a fault in the summary")

    monkeypatch.setattr(e0.e0_report, "summarise", broken)
    with pytest.raises(ValueError, match="a fault in the summary"):
        e0.main(
            [
                str(fixture_book["manifest"]),
                "--store",
                str(fixture_book["tmp"] / "store"),
                "--out",
                str(fixture_book["tmp"] / "out"),
                "--image-stamp",
                str(fixture_book["stamp_path"]),
            ]
        )

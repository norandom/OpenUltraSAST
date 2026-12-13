"""Run and govern the one frozen Langflow E0 replay (engine task 6.4)."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shlex
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.driver import e0, e0_change, e0_markdown, e0_record, e0_report, image_stamp
from openultrasast.cpg.backend import JoernBackend
from openultrasast.cpg.census import CENSUS_CONTRACT_VERSION
from openultrasast.hunt.producers import with_joern_cache
from openultrasast.hunt.table import FeatureTable
from openultrasast.memory import FileStore

CASE_ID = "langflow-get-flow-by-id-or-endpoint-name-2c9f498"
REPO = "langflow-ai/langflow"
HEAD = "f4a2179bfddf8581ff1b1c671bafbffd8d2886e4"
BASE = "2c9f498d664a3c32698b57d7c5e752625291060e"
ASKED_PATH = "src/backend/base/langflow/helpers/flow.py"
ASKED_BYTES = 17_624
QUERY_CEILING_SECONDS = 300
LOG_LIMIT_BYTES = 65_536
MINIMUM_STARTUP_SECONDS = 8.0
PROJECT_ROOT = Path(__file__).resolve().parents[2]

WEAK_ROWS = (
    "mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a:mage_ai/tests/orchestration/test_concurrency.py:8",
    "mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a:mage_ai/tests/orchestration/test_concurrency.py:19",
    "langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08:src/backend/base/langflow/api/v1/openai_responses.py:53",
    "hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479:agent/tests/api/test_run_preview.py:207",
)


class GovernedReplayError(RuntimeError):
    """The governed replay failed at the named evidence phase."""


def preflight_source(root: Path) -> dict[str, object]:
    """Open the exact asked source and refuse any size other than the frozen size."""
    source = root / ASKED_PATH
    try:
        size = len(source.read_bytes())
    except OSError as error:
        raise GovernedReplayError(f"preflight_unreadable:{type(error).__name__}") from error
    if size != ASKED_BYTES:
        raise GovernedReplayError(f"preflight_size_mismatch:{size}")
    receipt = {"path": ASKED_PATH, "bytes": size}
    print("OUSAST_LANGFLOW_PREFLIGHT " + json.dumps(receipt, sort_keys=True), flush=True)
    return receipt


def _mount(host: Path, container: str, *, read_only: bool = False) -> str:
    return f"{host.resolve()}:{container}" + (":ro" if read_only else "")


def docker_command(image: str, clone: Path, out: Path, engine_digest: str, work: Path | None = None) -> list[str]:
    """Return the immutable, networkless command used for the governed replay."""
    work = work or out.parent / ".langflow-e0-work"
    command = ["docker", "run", "--rm", "--init", "--network", "none", "--memory", "4g", "-w", "/app"]
    mounts = (
        (clone, "/repos/langflow-ai__langflow", False),
        (out, "/out", False),
        (work / "store", "/store", False),
        (work / "scratch", "/scratch", False),
        (PROJECT_ROOT / "benchmarks/unseen", "/app/benchmarks/unseen", True),
        (PROJECT_ROOT / "benchmarks/valid/pilot/pool-valid.toml", "/app/benchmarks/valid/pilot/pool-valid.toml", True),
        (PROJECT_ROOT / "benchmarks/measurements", "/app/benchmarks/measurements", True),
    )
    for host, container, read_only in mounts:
        command.extend(("-v", _mount(host, container, read_only=read_only)))
    command.extend(
        (
            "-e",
            f"OUSAST_ENGINE_IMAGE_DIGEST={engine_digest}",
            "-e",
            f"OUSAST_VALIDATION_IMAGE_ID={image}",
            "-e",
            "OUSAST_BOOK_REPOS=/repos",
            "-e",
            "TMPDIR=/scratch",
            "-e",
            f"OPENULTRASAST_CPG_QUERY_TIMEOUT={QUERY_CEILING_SECONDS}",
            "--entrypoint",
            "python",
            image,
            "-m",
            "benchmarks.driver.langflow_e0",
            "--run",
            "--store",
            "/store",
            "--out",
            "/out",
            "--command-file",
            "/out/command.txt",
        )
    )
    return command


def _process_kind(arguments: object) -> str:
    parts = [os.fsdecode(part) for part in arguments] if isinstance(arguments, Sequence) and not isinstance(arguments, (str, bytes)) else []
    script = next((Path(part).name for part in parts if part.endswith(".sc")), None)
    return script or (Path(parts[0]).name if parts else "unknown")


@contextlib.contextmanager
def process_trace() -> Iterator[list[str]]:
    """Record bounded process kinds; the process is disposable so its audit hook need not be removed."""
    found: list[str] = []

    def audit(event: str, arguments: tuple[Any, ...]) -> None:
        if event == "subprocess.Popen" and len(found) < 256:
            found.append(_process_kind(arguments[1]))

    sys.addaudithook(audit)
    yield found


def _is_positive(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value > 0


def _evidence_failure(record: Mapping[str, Any]) -> str | None:
    governance = record["governance"]
    if governance.get("standalone_census_processes") != 0:
        return "standalone_census_started"
    if not _is_positive(record["engine_processes"]["total"]):
        return "zero_engine_invocations"
    sessions = record["changes"][0]["sessions"]
    if len(sessions) != 1 or not sessions[0].get("started"):
        return "session_not_started"
    session = sessions[0]
    for field, reason in (
        ("input_proof_bytes", "nonpositive_input_proof"),
        ("source_bytes", "nonpositive_source_bytes"),
        ("graph_bytes", "nonpositive_graph_bytes"),
    ):
        if not _is_positive(session[field]):
            return reason
    if float(session["startup_seconds"]) < MINIMUM_STARTUP_SECONDS:
        return "implausible_startup"
    if session["questions_started"] != 2 or session["questions_answered"] != 2:
        return "questions_unanswered"
    if session.get("causes") != {"answered": 1}:
        return "row_questions_failed"
    return None


def govern_record(record: dict[str, Any]) -> str | None:
    """Set the governed outcome, returning the exact failed phase when present."""
    failure = _evidence_failure(record)
    governance = record["governance"]
    governance["status"] = "failed" if failure else "passed"
    governance["phase"] = failure or "row_questions_answered"
    return failure


def validate_governed_record(record: Mapping[str, Any]) -> None:
    """Validate the current schema and its fail-closed governed outcome."""
    governance = record.get("governance")
    if not isinstance(governance, Mapping):
        raise GovernedReplayError("missing_governance")
    identity = (governance.get("case_id"), governance.get("head"), governance.get("asked_path"), governance.get("preflight_bytes"))
    if identity != (CASE_ID, HEAD, ASKED_PATH, ASKED_BYTES):
        raise GovernedReplayError("frozen_identity_mismatch")
    if governance.get("query_ceiling_seconds") != QUERY_CEILING_SECONDS:
        raise GovernedReplayError("query_ceiling_changed")
    failure = _evidence_failure(record)
    outcome = ("failed", failure) if failure else ("passed", "row_questions_answered")
    if (governance.get("status"), governance.get("phase")) != outcome:
        raise GovernedReplayError(failure or "governance_outcome_mismatch")
    e0_record._validate_record(record, Path("record.json"))


def _selected_change(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    changes, freeze = e0.frozen_book(root / "benchmarks/driver/book/book.toml", root)
    selected = [change for change in changes if change.get("case_id") == CASE_ID]
    if len(selected) != 1:
        raise GovernedReplayError("frozen_case_missing_or_repeated")
    change = selected[0]
    if (change.get("repo"), change.get("head"), change.get("base"), change.get("path")) != (REPO, HEAD, BASE, ASKED_PATH):
        raise GovernedReplayError("frozen_case_identity_mismatch")
    return change, freeze


def _image_record(stamp: Mapping[str, Any], engine_paths: Mapping[str, str]) -> dict[str, Any]:
    names = ("content", "files", "bytes", "build", "roots")
    return {
        "stamp_digest": stamp["digest"],
        **{name: stamp[name] for name in names},
        "engine": dict(engine_paths),
        "code_digest": stamp["code_digest"],
        "code": stamp["code"],
    }


def _governance(preflight: Mapping[str, Any], kinds: Sequence[str], command: str) -> dict[str, Any]:
    return {
        "status": "passed",
        "phase": "row_questions_answered",
        "case_id": CASE_ID,
        "repo": REPO,
        "head": HEAD,
        "base": BASE,
        "asked_path": ASKED_PATH,
        "preflight_bytes": preflight["bytes"],
        "query_ceiling_seconds": QUERY_CEILING_SECONDS,
        "standalone_census_processes": sum(kind == "census.sc" for kind in kinds),
        "process_kinds": list(kinds),
        "docker_image_id": os.environ.get("OUSAST_VALIDATION_IMAGE_ID"),
        "command": command,
        "bounded_log_bytes": LOG_LIMIT_BYTES,
        "weak_call_rows_from_final_e0": list(WEAK_ROWS),
        "limitations": [
            "FastAPI request sources remain producer-specific.",
            "Receiver-aware member-call matching is deferred to engine work.",
            "This one-case E0 replay makes no recall, readiness, E1, or model claim.",
        ],
    }


def _record(
    freeze: Mapping[str, Any],
    entry: dict[str, Any],
    counted: Mapping[str, int],
    stamp: Mapping[str, Any],
    engine_paths: Mapping[str, str],
    keys: Mapping[str, Any],
    guard: Mapping[str, Any],
    preflight: Mapping[str, Any],
    kinds: Sequence[str],
    wall: float,
    command: str,
) -> dict[str, Any]:
    engine = e0_change.engine_processes(counted)
    entries = [entry]
    record = {
        "experiment": "E0",
        "spec": "engine-change-scoped-analysis, tasks.md 6.4",
        "census_contract_version": CENSUS_CONTRACT_VERSION,
        "book": {
            "manifest": "book.toml",
            "digest": e0.book.book_digest(PROJECT_ROOT / "benchmarks/driver/book/book.toml"),
            "frozen_at": freeze.get("frozen_at"),
            "changes": 1,
            "vulnerable": 1,
            "ordinary": 0,
        },
        "guard": guard,
        "image": _image_record(stamp, engine_paths),
        "api_keys": keys,
        "store": "/store",
        "engine_processes": {
            "total": sum(engine.values()),
            "by_program": engine,
            "all": sum(counted.values()),
            "all_by_program": dict(sorted(counted.items())),
        },
        "wall_seconds": round(wall, 3),
        "changes": entries,
        "governance": _governance(preflight, kinds, command),
    }
    record["summary"] = e0_report.summarise(entries)
    record["exit_status"] = e0_report.exit_status(entries)
    return record


def run_replay(store: Path, out: Path, command_file: Path) -> dict[str, Any]:
    """Run the frozen case after all input, image, key, and ceiling gates pass."""
    started = time.perf_counter()
    keys = e0.check_keys(os.environ)
    for name in keys["removed_empty"]:
        os.environ.pop(name, None)
    if JoernBackend().query_timeout != QUERY_CEILING_SECONDS:
        raise GovernedReplayError("query_ceiling_changed")
    stamp = image_stamp.check_image(image_stamp.STAMP_PATH, os.environ)
    image_stamp.verify_running(stamp, [*e0.running_code(), Path(__file__).resolve()])
    engine_paths = image_stamp.verify_engine(stamp, e0.ENGINE_PROGRAMS, os.environ)
    guard = e0.guard_identities(PROJECT_ROOT)
    change, freeze = _selected_change(PROJECT_ROOT)
    clone = e0.clone_path(Path(os.environ["OUSAST_BOOK_REPOS"]), REPO)
    e0.clones([change], clone.parent)
    with e0_change.checkout(clone, HEAD) as checkout:
        preflight = preflight_source(checkout)
    command = command_file.read_text(encoding="utf-8").strip()
    producers = with_joern_cache(FileStore(store))
    with process_trace() as kinds, e0_change.counting_processes() as counted:
        entry, rows = e0_change.measure_change(change, clone, producers, str(stamp["digest"]))
    FeatureTable(rows).write_jsonl(out / "rows.jsonl")
    record = _record(
        freeze,
        entry,
        counted,
        stamp,
        engine_paths,
        keys,
        guard,
        preflight,
        kinds,
        time.perf_counter() - started,
        command,
    )
    failure = govern_record(record)
    validate_governed_record(record)
    record_path = out / "record.json"
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    e0_record.load(record_path)
    report = e0_markdown.markdown(record)
    (out / "report.md").write_text(report, encoding="utf-8")
    if failure:
        raise GovernedReplayError(failure)
    return record


def launch(image: str, clone: Path, out: Path, engine_digest: str, work: Path) -> int:
    """Launch the immutable image and retain only a bounded tail of its output."""
    out.mkdir(parents=True, exist_ok=True)
    (work / "store").mkdir(parents=True, exist_ok=True)
    (work / "scratch").mkdir(parents=True, exist_ok=True)
    command = docker_command(image, clone, out, engine_digest, work)
    command_text = shlex.join(command)
    (out / "command.txt").write_text(command_text + "\n", encoding="utf-8")
    done = subprocess.run(command, capture_output=True, check=False)
    log = ((done.stdout or b"") + (done.stderr or b""))[-LOG_LIMIT_BYTES:]
    (out / "run.log").write_bytes(log)
    sys.stdout.buffer.write(log)
    return done.returncode


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--store", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--command-file", type=Path)
    parser.add_argument("--image")
    parser.add_argument("--clone", type=Path)
    parser.add_argument("--engine-digest")
    parser.add_argument("--work", type=Path)
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.run:
        if not all((args.image, args.clone, args.engine_digest, args.work)):
            parser.error("launch requires --image, --clone, --engine-digest, and --work")
        return launch(args.image, args.clone, args.out, args.engine_digest, args.work)
    try:
        run_replay(args.store, args.out, args.command_file)
    except Exception as error:  # noqa: BLE001 - command boundary records every failed phase
        failure = {"status": "failed", "phase": str(error).split(":", 1)[0], "error": f"{type(error).__name__}: {error}"[:500]}
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "failure.json").write_text(json.dumps(failure, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("OUSAST_LANGFLOW_FAILURE " + json.dumps(failure, sort_keys=True), flush=True)
        return 1
    print("OUSAST_LANGFLOW_RESULT passed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

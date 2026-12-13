"""Validate carried build census evidence against ``census.sc`` in the shipped image."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any

from openultrasast.cpg import backend as backend_module
from openultrasast.cpg.backend import JoernBackend
from openultrasast.cpg.census import BuildCensus

from .census_image_audit import (
    CensusImageValidationError,
    audited_runner,
    canonical_reference_name,
    independent_shard_census,
    validate_process_trace,
)
from .image_stamp import STAMP_PATH, check_image, verify_engine, verify_running

__all__ = [
    "CensusImageValidationError",
    "FIXTURE_BYTES_BY_ROUTE",
    "MINIMUM_JVM_SECONDS",
    "canonical_reference_name",
    "extract_image_record",
    "independent_shard_census",
    "validate_route",
]

RECORD_BEGIN = "---OUSAST-CENSUS-IMAGE-BEGIN---"
RECORD_END = "---OUSAST-CENSUS-IMAGE-END---"
# The measured minimum disposable JVM reference was 11.83s; 8s leaves 32% runner
# variance while still rejecting wrappers or failed launches that return promptly.
MINIMUM_JVM_SECONDS = 8.0
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
_REQUIRED_CENSUS_FIELDS = ("files", "methods", "calls", "file_names", "overlays", "max_heap_mb", "shards")
_COUNT_FIELDS = ("files", "methods", "calls", "max_heap_mb", "shards")

_FIXTURES: dict[str, tuple[str, str, dict[str, bytes]]] = {
    "python-direct": (
        "python",
        "app.py",
        {"app.py": b"from pathlib import Path\n\ndef read(name: str) -> str:\n    return Path(name).read_text()\n"},
    ),
    "typescript-direct": (
        "typescript",
        "handler.ts",
        {"handler.ts": b"import * as fs from 'fs';\nexport const read = (name: string): string => fs.readFileSync(name, 'utf8');\n"},
    ),
    "php-single": (
        "php",
        "app.php",
        {"app.php": b"<?php\nfunction read_name(string $name): string { return file_get_contents($name); }\n"},
    ),
    "php-sharded": (
        "php",
        "a.php",
        {
            "a.php": b"<?php\nfunction alpha(string $name): string { return file_get_contents($name); }\n",
            "b.php": b"<?php\nfunction beta(string $name): string { return file_get_contents($name); }\n",
        },
    ),
}
FIXTURE_BYTES_BY_ROUTE = {name: len(files[proof]) for name, (_, proof, files) in _FIXTURES.items()}


def extract_image_record(stdout: str) -> dict[str, Any]:
    """Return the one fenced record, failing on missing, repeated, or malformed output."""
    if stdout.count(RECORD_BEGIN) != 1 or stdout.count(RECORD_END) != 1:
        raise CensusImageValidationError("missing_record_fence")
    body = stdout.split(RECORD_BEGIN, 1)[1].split(RECORD_END, 1)[0].strip()
    try:
        payload = json.loads(body)
    except (TypeError, ValueError) as error:
        raise CensusImageValidationError("malformed_record") from error
    if not isinstance(payload, dict):
        raise CensusImageValidationError("malformed_record")
    return payload


def _positive(value: object, reason: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise CensusImageValidationError(reason)
    try:
        number = int(value)
    except (TypeError, ValueError) as error:
        raise CensusImageValidationError(reason) from error
    if number <= 0:
        raise CensusImageValidationError(reason)
    return number


def _duration(value: object, reason: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise CensusImageValidationError(reason)
    try:
        return float(value)
    except ValueError as error:
        raise CensusImageValidationError(reason) from error


def _required_census(value: object, side: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise CensusImageValidationError(f"missing_{side}_census")
    for field in _REQUIRED_CENSUS_FIELDS:
        if field not in value:
            raise CensusImageValidationError(f"missing_{side}_field:{field}")
    return value


def _validate_census_shape(census: Mapping[str, object], side: str) -> None:
    for field in ("files", "methods", "calls"):
        if isinstance(census[field], bool) or not isinstance(census[field], int) or census[field] < 0:  # type: ignore[operator]
            raise CensusImageValidationError(f"invalid_{side}_field:{field}")
    _positive(census["max_heap_mb"], f"invalid_{side}_field:max_heap_mb")
    _positive(census["shards"], f"invalid_{side}_field:shards")
    names, overlays = census["file_names"], census["overlays"]
    if not isinstance(names, list) or not names or not all(isinstance(item, str) and item for item in names):
        raise CensusImageValidationError(f"invalid_{side}_field:file_names")
    if len(names) != len(set(names)):
        raise CensusImageValidationError(f"invalid_{side}_field:file_names")
    if not isinstance(overlays, list) or not overlays or not all(isinstance(item, str) and item for item in overlays):
        raise CensusImageValidationError(f"invalid_{side}_field:overlays")


def _compare_censuses(carried: Mapping[str, object], reference: Mapping[str, object]) -> None:
    for field in _COUNT_FIELDS:
        if carried[field] != reference[field]:
            raise CensusImageValidationError(f"census_mismatch:{field}")
    if tuple(carried["file_names"]) != tuple(reference["file_names"]):  # type: ignore[arg-type]
        raise CensusImageValidationError("census_mismatch:file_names")
    if tuple(carried["overlays"]) != tuple(reference["overlays"]):  # type: ignore[arg-type]
        raise CensusImageValidationError("census_mismatch:overlays")


def validate_route(route: Mapping[str, object]) -> None:
    """Fail unless a route has positive proof, plausible runtimes, and an equivalent census."""
    preflight = route.get("preflight")
    evidence = route.get("build_evidence")
    if not isinstance(preflight, Mapping) or not isinstance(evidence, Mapping):
        raise CensusImageValidationError("missing_route_evidence")
    _positive(preflight.get("bytes"), "zero_preflight")
    _positive(evidence.get("input_proof_bytes"), "zero_input_proof")
    _positive(evidence.get("source_bytes"), "zero_source_bytes")
    _positive(evidence.get("graph_bytes"), "zero_graph_bytes")
    if _duration(route.get("build_seconds", 0), "invalid_build_runtime") < MINIMUM_JVM_SECONDS:
        raise CensusImageValidationError("implausible_build_runtime")
    if _duration(route.get("reference_seconds", 0), "invalid_reference_runtime") < MINIMUM_JVM_SECONDS:
        raise CensusImageValidationError("implausible_reference_runtime")
    carried = _required_census(route.get("carried"), "carried")
    reference = _required_census(route.get("reference"), "reference")
    _validate_census_shape(carried, "carried")
    _validate_census_shape(reference, "reference")
    _compare_censuses(carried, reference)
    validate_process_trace(route)


def _census_record(census: BuildCensus) -> dict[str, object]:
    return {
        "files": census.files,
        "methods": census.methods,
        "calls": census.calls,
        "file_names": list(census.file_names),
        "overlays": list(census.overlays),
        "max_heap_mb": census.max_heap_mb,
        "shards": census.shards,
    }


def _preflight(route: str, source: Path) -> dict[str, object]:
    body = source.read_bytes()
    receipt = {"route": route, "path": str(source), "bytes": len(body)}
    if not body:
        raise CensusImageValidationError("zero_preflight")
    print("OUSAST_PREFLIGHT " + json.dumps(receipt, sort_keys=True), flush=True)
    return {"path": str(source), "bytes": len(body)}


def _write_fixture(parent: Path, route: str) -> tuple[Path, str, Path]:
    language, proof_name, files = _FIXTURES[route]
    root = parent / route
    root.mkdir()
    for name, body in files.items():
        (root / name).write_bytes(body)
    return root, language, root / proof_name


def _measure_route(parent: Path, route: str) -> dict[str, object]:
    root, language, proof_source = _write_fixture(parent, route)
    preflight = _preflight(route, proof_source)
    processes: list[dict[str, object]] = []
    overlays: list[tuple[Path, BuildCensus]] = []
    backend = JoernBackend(runner=audited_runner(route, root, processes, overlays), falls_back_to_raw_graph=False)
    started = time.monotonic()
    result = backend.build(root, language=language)
    build_seconds = time.monotonic() - started
    if result is None or result.build_evidence is None:
        failure = backend.last_evidence_failure or backend.last_failure or "no graph/evidence"
        raise CensusImageValidationError(f"{route}_build_failed:{failure}")
    try:
        return _compare_route_result(route, backend, result, build_seconds, preflight, processes, overlays)
    finally:
        if result.cleanup is not None:
            result.cleanup()


def _compare_route_result(
    route: str,
    backend: JoernBackend,
    result: Any,
    build_seconds: float,
    preflight: Mapping[str, object],
    processes: list[dict[str, object]],
    overlays: list[tuple[Path, BuildCensus]],
) -> dict[str, object]:
    evidence = result.build_evidence
    final_shards = overlays[-evidence.census.shards :]
    if len(final_shards) != evidence.census.shards:
        raise CensusImageValidationError("missing_shard_evidence")
    if route == "php-sharded" and [path.name for path, _ in final_shards] != ["cpg.bin", "cpg-excluded.bin"]:
        raise CensusImageValidationError("unexpected_shard_sequence")
    started = time.monotonic()
    reference_start = len(processes)
    raw_references = [backend.query(path, "census", {}) for path, _ in final_shards]
    reference_seconds = time.monotonic() - started
    for index, process in enumerate(processes):
        process["phase"] = "reference" if index >= reference_start else "build"
    if not all(isinstance(payload, Mapping) for payload in raw_references):
        raise CensusImageValidationError(f"{route}_reference_failed")
    reference = independent_shard_census(raw_references, expected_shards=evidence.census.shards)  # type: ignore[arg-type]
    record = {
        "route": route,
        "preflight": dict(preflight),
        "build_evidence": {
            "input_proof_path": evidence.input.path,
            "input_proof_bytes": evidence.input.bytes_read,
            "source_bytes": evidence.source_bytes,
            "graph_bytes": evidence.graph_bytes,
        },
        "carried": _census_record(evidence.census),
        "reference": reference,
        "raw_reference_shards": raw_references,
        "final_shard_paths": [str(path) for path, _ in final_shards],
        "carried_shard_censuses": [_census_record(census) for _, census in final_shards],
        "build_seconds": build_seconds,
        "reference_seconds": reference_seconds,
        "processes": processes,
    }
    if route == "php-sharded":
        record["stable_aggregation"] = record["carried"] == reference
    validate_route(record)
    return record


def _native_php() -> dict[str, object]:
    found = shutil.which("php")
    if found is None:
        raise CensusImageValidationError("native_php_missing")
    path = Path(found).resolve()
    is_native = path.read_bytes()[:4] == b"\x7fELF"
    done = subprocess.run([str(path), "--version"], capture_output=True, text=True, timeout=30, check=False)
    if done.returncode != 0 or not is_native:
        raise CensusImageValidationError("native_php_invalid")
    return {"path": str(path), "is_native_elf": is_native, "version": (done.stdout or done.stderr).splitlines()[0]}


def _negative_cases(raw_shards: Sequence[Mapping[str, object]]) -> dict[str, str]:
    route = {
        "route": "python-direct",
        "preflight": {"bytes": 1},
        "build_evidence": {"input_proof_bytes": 1, "source_bytes": 1, "graph_bytes": 1},
        "carried": _census_record(BuildCensus(1, 1, 1, ("a.php",), ("base",), 2048)),
        "reference": _census_record(BuildCensus(1, 1, 1, ("a.php",), ("base",), 2048)),
        "build_seconds": MINIMUM_JVM_SECONDS,
        "reference_seconds": MINIMUM_JVM_SECONDS,
        "processes": [
            {"kind": "pysrc2cpg", "phase": "build", "executed_command": ["pysrc2cpg"], "returncode": 0},
            {"kind": "overlay.sc", "phase": "build", "executed_command": ["joern", "overlay.sc"], "returncode": 0},
            {"kind": "census.sc", "phase": "reference", "executed_command": ["joern", "census.sc"], "returncode": 0},
        ],
    }
    mutations = {
        "missing": lambda item: item["reference"].pop("calls"),
        "zero_proof": lambda item: item["build_evidence"].update(input_proof_bytes=0),
        "zero_graph": lambda item: item["build_evidence"].update(graph_bytes=0),
        "mismatch": lambda item: item["reference"].update(methods=2),
        "fast_runtime": lambda item: item.update(build_seconds=0.01),
    }
    failures = {name: _failure_for(route, mutation) for name, mutation in mutations.items()}
    failures["partial_shard"] = _partial_shard_failure(raw_shards)
    failures["missing_shard"] = _missing_shard_failure(raw_shards)
    return failures


def _failure_for(route: Mapping[str, object], mutation: Any) -> str:
    broken = deepcopy(route)
    mutation(broken)
    try:
        validate_route(broken)
    except CensusImageValidationError as error:
        return str(error)
    raise CensusImageValidationError("broken_instrument_was_accepted")


def _partial_shard_failure(raw_shards: Sequence[Mapping[str, object]]) -> str:
    inconsistent = [dict(payload) for payload in raw_shards]
    inconsistent[-1]["maxHeapMB"] = "1"
    try:
        independent_shard_census(inconsistent, expected_shards=len(raw_shards))
    except CensusImageValidationError as error:
        return str(error)
    raise CensusImageValidationError("partial_shard_was_accepted")


def _missing_shard_failure(raw_shards: Sequence[Mapping[str, object]]) -> str:
    try:
        independent_shard_census(raw_shards[:-1], expected_shards=len(raw_shards))
    except CensusImageValidationError as error:
        return str(error)
    raise CensusImageValidationError("missing_shard_was_accepted")


def _verified_image(docker_id: str, *, running_path: Path | None = None, extra_programs: Sequence[str] = ()) -> dict[str, object]:
    stamp = check_image(STAMP_PATH, os.environ)
    harness_path = running_path or Path(__file__).resolve()
    running = {harness_path.stem: str(harness_path), "cpg_backend": str(Path(backend_module.__file__).resolve())}
    verify_running(stamp, tuple(running.values()))
    programs = ("joern", "joern-parse", "pysrc2cpg", "jssrc2cpg", "php2cpg", *extra_programs)
    engine_paths = verify_engine(stamp, programs, os.environ)
    return {
        "docker_id": docker_id,
        "engine_stamp": stamp["digest"],
        "code_stamp": stamp["code_digest"],
        "build": stamp["build"],
        "stamp_files_verified": True,
        "running_code_verified": running,
        "engine_paths_verified": engine_paths,
    }


def run() -> dict[str, object]:
    docker_id = os.environ.get("OUSAST_VALIDATION_IMAGE_ID", "")
    if _IMAGE_ID.fullmatch(docker_id) is None:
        raise CensusImageValidationError("missing_image_identity")
    image = _verified_image(docker_id)
    php = _native_php()
    with tempfile.TemporaryDirectory(prefix="ousast-census-image-", dir="/var/tmp") as scratch:
        routes = [_measure_route(Path(scratch), route) for route in _FIXTURES]
    sharded = next(route for route in routes if route["route"] == "php-sharded")
    return {
        "status": "passed",
        "image": image,
        "php": php,
        "routes": routes,
        "negative_cases": _negative_cases(sharded["raw_reference_shards"]),  # type: ignore[arg-type]
    }


def _print_record(record: Mapping[str, object]) -> None:
    print(RECORD_BEGIN)
    print(json.dumps(record, indent=2, sort_keys=True))
    print(RECORD_END)


def main() -> int:
    try:
        record = run()
    except Exception as error:  # noqa: BLE001 - command boundary must record every instrument failure
        _print_record({"status": "failed", "error": f"{type(error).__name__}: {error}"})
        return 1
    _print_record(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

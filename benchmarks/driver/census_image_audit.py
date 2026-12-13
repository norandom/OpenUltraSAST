"""Independent census derivation and actual-process audit for the image harness."""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypedDict

from openultrasast.cpg.census import BuildCensus, parse_build_census


class CensusImageValidationError(RuntimeError):
    """The shipped-image census instrument did not establish its claimed result."""


class _RawCensus(TypedDict):
    files: int
    methods: int
    calls: int
    file_names: list[str]
    overlays: list[str]
    max_heap_mb: int


def canonical_reference_name(name: str) -> str:
    """Translate only Joern's exact raw synthetic file marker into the carried contract marker."""
    return "<unknown>" if name in {"N/A", "<includes>"} else name


def _raw_reference(payload: Mapping[str, object]) -> _RawCensus:
    required = ("files", "methods", "calls", "file_names", "overlays", "maxHeapMB")
    missing = next((field for field in required if field not in payload), None)
    if missing is not None:
        raise CensusImageValidationError(f"missing_reference_field:{missing}")
    names = payload["file_names"]
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise CensusImageValidationError("malformed_reference_census")
    try:
        return {
            "files": int(str(payload["files"])),
            "methods": int(str(payload["methods"])),
            "calls": int(str(payload["calls"])),
            "file_names": [canonical_reference_name(name) for name in names],
            "overlays": [item for item in str(payload["overlays"]).split(",") if item],
            "max_heap_mb": int(str(payload["maxHeapMB"])),
        }
    except (TypeError, ValueError) as error:
        raise CensusImageValidationError("malformed_reference_census") from error


def independent_shard_census(payloads: Sequence[Mapping[str, object]], *, expected_shards: int) -> dict[str, object]:
    """Derive aggregate evidence directly from raw per-shard ``census.sc`` payloads."""
    if len(payloads) != expected_shards:
        raise CensusImageValidationError("missing_shard_evidence")
    shards = [_raw_reference(payload) for payload in payloads]
    overlays: set[tuple[str, ...]] = {tuple(shard["overlays"]) for shard in shards}
    heaps = {shard["max_heap_mb"] for shard in shards}
    if len(overlays) != 1 or len(heaps) != 1:
        raise CensusImageValidationError("partial_shard")
    stable_names = list(dict.fromkeys(name for shard in shards for name in shard["file_names"]))
    return {
        "files": sum(int(shard["files"]) for shard in shards),
        "methods": sum(int(shard["methods"]) for shard in shards),
        "calls": sum(int(shard["calls"]) for shard in shards),
        "file_names": stable_names,
        "overlays": list(next(iter(overlays))),
        "max_heap_mb": next(iter(heaps)),
        "shards": expected_shards,
    }


def command_kind(command: Sequence[str]) -> str:
    script = next((Path(part).name for part in command if part.endswith(".sc")), None)
    if script is not None:
        return script
    program = Path(command[0]).name
    if program.startswith("php2cpg"):
        return "php2cpg"
    if program.startswith("php"):
        return "php"
    return program


EXPECTED_ROUTE_KINDS = {
    "python-direct": ["pysrc2cpg", "overlay.sc", "census.sc"],
    "typescript-direct": ["jssrc2cpg", "overlay.sc", "census.sc"],
    "php-single": ["php", "php", "php2cpg", "overlay.sc", "census.sc"],
    "php-sharded": [
        "php",
        "php",
        "php2cpg",
        "php2cpg",
        "php2cpg",
        "php2cpg",
        "overlay.sc",
        "php2cpg",
        "overlay.sc",
        "php2cpg",
        "overlay.sc",
        "census.sc",
        "census.sc",
    ],
    "python-fallback": ["joern-parse", "overlay.sc", "census.sc"],
    "java-parse": ["joern-parse", "overlay.sc", "census.sc"],
    "java-direct-fallback": ["joern-parse", "javasrc2cpg", "overlay.sc", "census.sc"],
    "c-parse": ["joern-parse", "overlay.sc", "census.sc"],
    "c-direct-fallback": ["joern-parse", "c2cpg.sh", "overlay.sc", "census.sc"],
    "cpp-parse": ["joern-parse", "overlay.sc", "census.sc"],
    "cpp-direct-fallback": ["joern-parse", "c2cpg.sh", "overlay.sc", "census.sc"],
}
_DIRECT_FALLBACK_ROUTES = frozenset({"java-direct-fallback", "c-direct-fallback", "cpp-direct-fallback"})


def validate_process_trace(route: Mapping[str, object]) -> None:
    processes = route.get("processes")
    expected = EXPECTED_ROUTE_KINDS.get(str(route.get("route")))
    if not isinstance(processes, list) or expected is None:
        raise CensusImageValidationError("missing_route_trace")
    kinds = [process.get("kind") for process in processes if isinstance(process, Mapping)]
    if kinds != expected or len(kinds) != len(processes):
        raise CensusImageValidationError("unexpected_route_trace")
    for index, process in enumerate(processes):
        expected_code = 1 if route.get("route") in _DIRECT_FALLBACK_ROUTES and index == 0 else 0
        if process.get("returncode") != expected_code or not process.get("executed_command"):
            raise CensusImageValidationError("failed_route_process")
    if any(process.get("kind") == "census.sc" and process.get("phase") != "reference" for process in processes):
        raise CensusImageValidationError("standalone_census_in_build")
    if any(process.get("kind") != "census.sc" and process.get("phase") != "build" for process in processes):
        raise CensusImageValidationError("unexpected_process_phase")


def audited_runner(
    route: str,
    root: Path,
    processes: list[dict[str, object]],
    overlays: list[tuple[Path, BuildCensus]],
    *,
    force_parse_failure: bool = False,
    refuse_overlay_evidence: bool = False,
) -> Callable[..., subprocess.CompletedProcess[str]]:
    """Invoke the image's real binaries and record the exact command and outcome."""

    def run(command: Sequence[object], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        backend_command = [str(part) for part in command]
        kind = command_kind(backend_command)
        is_whole_php = is_whole_php_command(route, root, backend_command)
        executed = [*backend_command, "--exclude", str(root / "b.php")] if is_whole_php else list(backend_command)
        if force_parse_failure and kind == "joern-parse":
            language = executed.index("--language") + 1
            executed[language] = "__ousast_invalid__"
        environment = dict(os.environ)
        environment["JAVA_TOOL_OPTIONS"] = f"{environment.get('JAVA_TOOL_OPTIONS', '').strip()} -Xmx2048m".strip()
        started = time.monotonic()
        done = subprocess.run(executed, env=environment, **kwargs)
        seconds = time.monotonic() - started
        stdout, stderr = done.stdout or "", done.stderr or ""
        if is_whole_php and done.returncode == 0:
            warning = f"\nWARN AstCreationPass Failed to process '{root / 'b.php'}'\n"
            stdout, stderr = stdout + warning, stderr + warning
        processes.append(_process_record(kind, backend_command, executed, done.returncode, seconds))
        if kind == "overlay.sc" and done.returncode == 0:
            overlays.append((_graph_parameter(backend_command), parse_build_census(stdout)))
            if refuse_overlay_evidence:
                stdout = "overlay completed without a census payload"
        return subprocess.CompletedProcess(executed, done.returncode, stdout, stderr)

    return run


def is_whole_php_command(route: str, root: Path, command: Sequence[str]) -> bool:
    """Whether this is an unexcluded frontend attempt over the original sharded fixture root."""
    return route == "php-sharded" and command_kind(command) == "php2cpg" and str(root) in command and "--exclude" not in command


def _process_record(kind: str, backend: list[str], executed: list[str], returncode: int, seconds: float) -> dict[str, object]:
    return {
        "kind": kind,
        "backend_command": backend,
        "executed_command": executed,
        "returncode": returncode,
        "seconds": seconds,
    }


def _graph_parameter(command: Sequence[str]) -> Path:
    parameter = next((part for part in command if part.startswith("cpgFile=")), None)
    if parameter is None:
        raise CensusImageValidationError("missing_graph_parameter")
    return Path(parameter.split("=", 1)[1])

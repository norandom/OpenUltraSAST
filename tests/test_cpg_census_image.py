"""Carried-census validation in the shipped image."""

from __future__ import annotations

import json
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.driver.census_image import (
    FIXTURE_BYTES_BY_ROUTE,
    MINIMUM_JVM_SECONDS,
    CensusImageValidationError,
    canonical_reference_name,
    extract_image_record,
    independent_shard_census,
    validate_route,
)
from benchmarks.driver.census_image_audit import EXPECTED_ROUTE_KINDS, is_whole_php_command

IMAGE = "openultrasast:dev"


def _route() -> dict[str, object]:
    census = {
        "files": 2,
        "methods": 2,
        "calls": 3,
        "file_names": ["app.py", "<unknown>"],
        "overlays": ["base", "dataflowOss"],
        "max_heap_mb": 2048,
        "shards": 1,
    }
    return {
        "route": "python-direct",
        "preflight": {"path": "/var/tmp/case/app.py", "bytes": 20},
        "build_evidence": {"input_proof_bytes": 20, "source_bytes": 20, "graph_bytes": 100},
        "carried": census,
        "reference": deepcopy(census),
        "build_seconds": MINIMUM_JVM_SECONDS,
        "reference_seconds": MINIMUM_JVM_SECONDS,
        "processes": [
            {"kind": "pysrc2cpg", "phase": "build", "executed_command": ["/opt/joern-cli/pysrc2cpg"], "returncode": 0},
            {"kind": "overlay.sc", "phase": "build", "executed_command": ["/opt/joern-cli/joern", "overlay.sc"], "returncode": 0},
            {"kind": "census.sc", "phase": "reference", "executed_command": ["/opt/joern-cli/joern", "census.sc"], "returncode": 0},
        ],
    }


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        (lambda route: route["reference"].pop("calls"), "missing_reference_field:calls"),
        (lambda route: route["build_evidence"].update(input_proof_bytes=0), "zero_input_proof"),
        (lambda route: route["build_evidence"].update(graph_bytes=0), "zero_graph_bytes"),
        (lambda route: route.update(build_seconds=0.01), "implausible_build_runtime"),
        (lambda route: route["reference"].update(methods=9), "census_mismatch:methods"),
        (lambda route: route["reference"].update(file_names=["<unknown>", "app.py"]), "census_mismatch:file_names"),
        (lambda route: route["processes"].insert(0, {"kind": "joern-parse"}), "unexpected_route_trace"),
    ],
)
def test_route_validation_fails_loudly_on_broken_measurements(mutation, reason) -> None:  # type: ignore[no-untyped-def]
    route = _route()
    mutation(route)

    with pytest.raises(CensusImageValidationError, match=f"^{reason}$"):
        validate_route(route)


def test_route_validation_accepts_complete_equivalent_evidence() -> None:
    validate_route(_route())


def test_image_record_extraction_requires_one_complete_fence() -> None:
    body = 'noise\n---OUSAST-CENSUS-IMAGE-BEGIN---\n{"status":"passed"}\n---OUSAST-CENSUS-IMAGE-END---\n'
    assert extract_image_record(body) == {"status": "passed"}
    with pytest.raises(CensusImageValidationError, match="missing_record_fence"):
        extract_image_record("{}")


@pytest.mark.parametrize(
    ("raw", "contract"),
    [
        ("N/A", "<unknown>"),
        ("<includes>", "<unknown>"),
        ("<unknown>", "<unknown>"),
        ("<Includes>", "<Includes>"),
        ("<includes> ", "<includes> "),
        ("includes", "includes"),
        ("n/a", "n/a"),
        ("N/A ", "N/A "),
        ("UNKNOWN", "UNKNOWN"),
    ],
)
def test_only_joerns_exact_raw_synthetic_names_are_canonicalized(raw: str, contract: str) -> None:
    assert canonical_reference_name(raw) == contract


def test_independent_shard_reference_derives_exact_stable_order_without_production_aggregation() -> None:
    raw = [
        {
            "files": "2",
            "methods": "3",
            "calls": "4",
            "file_names": ["a.php", "N/A"],
            "overlays": "base,dataflowOss",
            "maxHeapMB": "2048",
        },
        {
            "files": "2",
            "methods": "5",
            "calls": "6",
            "file_names": ["N/A", "b.php"],
            "overlays": "base,dataflowOss",
            "maxHeapMB": "2048",
        },
    ]

    assert independent_shard_census(raw, expected_shards=2) == {
        "files": 4,
        "methods": 8,
        "calls": 10,
        "file_names": ["a.php", "<unknown>", "b.php"],
        "overlays": ["base", "dataflowOss"],
        "max_heap_mb": 2048,
        "shards": 2,
    }
    with pytest.raises(CensusImageValidationError, match="^missing_shard_evidence$"):
        independent_shard_census(raw[:1], expected_shards=2)


def test_only_the_original_php_tree_is_forced_to_report_the_visible_drop() -> None:
    root = Path("/var/tmp/case")

    assert is_whole_php_command("php-sharded", root, ["php2cpg", str(root), "-o", "/tmp/cpg.bin"])
    assert not is_whole_php_command(
        "php-sharded",
        root,
        ["php2cpg", "/tmp/excluded-root", "-o", "/tmp/cpg-excluded.bin"],
    )
    assert not is_whole_php_command(
        "php-sharded",
        root,
        ["php2cpg", str(root), "-o", "/tmp/cpg.bin", "--exclude", str(root / "b.php")],
    )


def _image_identity() -> str:
    try:
        done = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        pytest.skip(f"no docker daemon to run the shipped image: {error}")
    if done.returncode != 0:
        pytest.skip(f"the {IMAGE} image is absent: {(done.stderr or '').strip()[:160]}")
    identity = done.stdout.strip()
    if len(identity) == 64:
        identity = f"sha256:{identity}"
    assert identity.startswith("sha256:") and len(identity) == 71
    return identity


def _run_image_validation(identity: str) -> dict[str, object]:
    stamp = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "python", identity, "-m", "benchmarks.driver.image_stamp", "show"],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert stamp.returncode == 0 and len(stamp.stdout.strip()) == 64, stamp.stderr[-2000:]
    command = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--network",
        "none",
        "--memory",
        "4g",
        "--entrypoint",
        "python",
        "-e",
        f"OUSAST_VALIDATION_IMAGE_ID={identity}",
        "-e",
        f"OUSAST_ENGINE_IMAGE_DIGEST={stamp.stdout.strip()}",
        identity,
        "-m",
        "benchmarks.driver.census_image",
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=2400, check=False)
    tail = ((done.stdout or "") + (done.stderr or ""))[-4000:]
    assert done.returncode == 0, f"shipped-image census validation exited {done.returncode}:\n{tail}"
    record = extract_image_record(done.stdout)
    print("OUSAST_CENSUS_IMAGE_RECORD " + json.dumps(record, sort_keys=True))
    return record


def _assert_image_binding(record: dict[str, object], identity: str) -> None:
    assert record["status"] == "passed"
    assert record["image"]["docker_id"] == identity
    assert record["image"]["stamp_files_verified"] is True
    assert set(record["image"]["running_code_verified"]) == {"census_image", "cpg_backend"}
    assert set(record["image"]["engine_paths_verified"]) == {
        "JAVA_HOME",
        "java",
        "joern",
        "joern-parse",
        "jssrc2cpg",
        "php2cpg",
        "pysrc2cpg",
    }
    assert record["php"]["is_native_elf"] is True
    assert record["php"]["path"].startswith("/")


def _assert_route_records(record: dict[str, object]) -> None:
    routes = {route["route"]: route for route in record["routes"]}
    assert set(routes) == set(FIXTURE_BYTES_BY_ROUTE)
    for name, expected_bytes in FIXTURE_BYTES_BY_ROUTE.items():
        route = routes[name]
        assert route["preflight"]["bytes"] == expected_bytes
        assert route["preflight"]["bytes"] > 0
        validate_route(route)
    sharded = routes["php-sharded"]
    assert sharded["carried"]["shards"] == 2
    assert sharded["stable_aggregation"] is True
    assert sharded["carried"]["file_names"] == ["a.php", "<unknown>", "b.php"]
    assert len(sharded["raw_reference_shards"]) == 2
    assert [Path(path).name for path in sharded["final_shard_paths"]] == ["cpg.bin", "cpg-excluded.bin"]
    for name in routes:
        kinds = EXPECTED_ROUTE_KINDS[name]
        assert [process["kind"] for process in routes[name]["processes"]] == kinds
        assert all(process["returncode"] == 0 and process["executed_command"] for process in routes[name]["processes"])
    assert sharded["carried"]["overlays"] and sharded["carried"]["max_heap_mb"] > 0
    assert record["negative_cases"] == {
        "mismatch": "census_mismatch:methods",
        "missing": "missing_reference_field:calls",
        "missing_shard": "missing_shard_evidence",
        "partial_shard": "partial_shard",
        "fast_runtime": "implausible_build_runtime",
        "zero_graph": "zero_graph_bytes",
        "zero_proof": "zero_input_proof",
    }
    assert json.dumps(record, sort_keys=True)


@pytest.mark.docker
def test_direct_and_sharded_routes_match_the_independent_census_in_the_shipped_image() -> None:
    identity = _image_identity()
    record = _run_image_validation(identity)

    _assert_image_binding(record, identity)
    _assert_route_records(record)

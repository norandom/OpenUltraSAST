"""Parse/fallback census validation in the shipped immutable image."""

from __future__ import annotations

import json
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.driver.census_image import MINIMUM_JVM_SECONDS, CensusImageValidationError, extract_image_record
from benchmarks.driver.census_image_audit import EXPECTED_ROUTE_KINDS
from benchmarks.driver.census_parse_image import (
    EXPECTED_MEMBERS_BY_ROUTE,
    PARSE_FIXTURE_BYTES_BY_ROUTE,
    unchanged_question_payloads,
    validate_parse_route,
)

IMAGE = "openultrasast:dev"


def _route(name: str = "python-fallback") -> dict[str, object]:
    census = {
        "files": 3,
        "methods": 4,
        "calls": 5,
        "file_names": ["app.py", "support.py", "<unknown>"],
        "overlays": ["base", "controlflow", "dataflowOss"],
        "max_heap_mb": 2048,
        "shards": 1,
    }
    return {
        "route": name,
        "route_mode": "parse-fallback",
        "preflight": {"path": "/var/tmp/case/app.py", "bytes": 20},
        "build_evidence": {"input_proof_bytes": 20, "source_bytes": 40, "graph_bytes": 100},
        "carried": census,
        "reference": deepcopy(census),
        "expected_members": ["app.py", "support.py"],
        "build_seconds": MINIMUM_JVM_SECONDS,
        "reference_seconds": MINIMUM_JVM_SECONDS,
        "processes": [
            {
                "kind": "joern-parse",
                "phase": "build",
                "executed_command": ["/opt/joern-cli/joern-parse", "--language", "pythonsrc"],
                "returncode": 0,
            },
            {
                "kind": "overlay.sc",
                "phase": "build",
                "executed_command": ["/opt/joern-cli/joern", "--script", "overlay.sc"],
                "returncode": 0,
            },
            {
                "kind": "census.sc",
                "phase": "reference",
                "executed_command": ["/opt/joern-cli/joern", "--script", "census.sc"],
                "returncode": 0,
            },
        ],
    }


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        (lambda route: route.update(expected_members=["app.py", "missing.py"]), "whole_repository_membership"),
        (lambda route: route["processes"][2].update(phase="build"), "standalone_census_in_build"),
        (lambda route: route["build_evidence"].update(input_proof_bytes=0), "zero_input_proof"),
        (lambda route: route.update(build_seconds=0.01), "implausible_build_runtime"),
        (lambda route: route["reference"].update(calls=99), "census_mismatch:calls"),
    ],
)
def test_parse_route_validation_fails_visibly(mutation, reason) -> None:  # type: ignore[no-untyped-def]
    route = _route()
    mutation(route)

    with pytest.raises(CensusImageValidationError, match=f"^{reason}$"):
        validate_parse_route(route)


def test_parse_route_validation_accepts_whole_repository_and_reference_only_census() -> None:
    validate_parse_route(_route())


def test_dominance_and_taint_payloads_are_frozen_at_the_existing_semantics() -> None:
    assert unchanged_question_payloads() == {
        "dominance": {
            "contextEvidence": "true",
            "dischargers": ["require_auth"],
            "dischargersByKind": "",
            "documentShape": "",
            "file": "app.py",
            "function": "read",
            "operationRequires": "",
            "operations": ["Repository.read"],
        },
        "taint": {
            "boundedSinks": [],
            "callDepth": "0",
            "dispatchApply": [],
            "dispatchValue": [],
            "fieldParameterSources": "false",
            "file": "app.py",
            "fixedOrigin": "false",
            "function": "read",
            "guards": [],
            "hookCallbacks": "",
            "originAnchors": [],
            "parameterSources": "false",
            "quotedSanitizers": [],
            "routeRegistrars": ["Router.get"],
            "sanitizers": ["safe_path"],
            "sinks": ["Path.read_text"],
            "sources": ["request.args"],
            "trace": "true",
        },
    }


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
    return identity if identity.startswith("sha256:") else f"sha256:{identity}"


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
        "benchmarks.driver.census_parse_image",
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=3000, check=False)
    tail = ((done.stdout or "") + (done.stderr or ""))[-6000:]
    assert done.returncode == 0, f"shipped-image parse validation exited {done.returncode}:\n{tail}"
    record = extract_image_record(done.stdout)
    print("OUSAST_CENSUS_PARSE_IMAGE_RECORD " + json.dumps(record, sort_keys=True))
    return record


def _assert_image_binding(record: dict[str, object], identity: str) -> None:
    assert record["status"] == "passed"
    assert record["image"]["docker_id"] == identity
    assert record["image"]["stamp_files_verified"] is True
    assert set(record["image"]["running_code_verified"]) == {"census_parse_image", "cpg_backend"}
    assert {"JAVA_HOME", "java", "joern", "joern-parse", "pysrc2cpg", "javasrc2cpg", "c2cpg.sh"} <= set(
        record["image"]["engine_paths_verified"]
    )
    assert record["native_environment"]["php"]["is_native_elf"] is True


def _assert_route_records(record: dict[str, object]) -> None:
    routes = {route["route"]: route for route in record["routes"]}
    assert set(routes) == set(PARSE_FIXTURE_BYTES_BY_ROUTE)
    for name, expected_bytes in PARSE_FIXTURE_BYTES_BY_ROUTE.items():
        route = routes[name]
        assert route["preflight"]["bytes"] == expected_bytes > 0
        assert set(route["expected_members"]) == EXPECTED_MEMBERS_BY_ROUTE[name]
        assert set(route["expected_members"]) <= set(route["carried"]["file_names"])
        assert route["carried"] == route["reference"]
        validate_parse_route(route)
        assert [process["kind"] for process in route["processes"]] == EXPECTED_ROUTE_KINDS[name]
    assert record["query_semantics"]["payloads"] == json.loads(json.dumps(unchanged_question_payloads()))
    assert record["query_semantics"]["ceiling"] == {
        "configured_300_seconds": 300,
        "configured_custom_seconds": 301,
        "default_seconds": 300,
        "environment": "OPENULTRASAST_CPG_QUERY_TIMEOUT",
    }
    assert record["negative_cases"] == {
        "evidence_refusal": "missing_fence",
        "fallback_after_evidence_refusal": "not_started",
        "fast_runtime": "implausible_build_runtime",
        "missing_evidence": "missing_reference_field:calls",
        "mismatched_evidence": "census_mismatch:methods",
        "standalone_census": "standalone_census_in_build",
        "zero_proof": "zero_input_proof",
    }


@pytest.mark.docker
def test_parse_and_fallback_routes_preserve_semantics_in_the_shipped_image() -> None:
    identity = _image_identity()
    record = _run_image_validation(identity)

    _assert_image_binding(record, identity)
    _assert_route_records(record)

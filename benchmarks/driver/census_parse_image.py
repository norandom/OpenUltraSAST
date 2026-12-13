"""Validate parse and direct-fallback census routes in the shipped image."""

from __future__ import annotations

import json
import os
import tempfile
import time
from collections.abc import Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast

from openultrasast.cpg import backend as backend_module
from openultrasast.cpg.backend import QUERY_TIMEOUT_ENV, JoernBackend
from openultrasast.hunt.annotations import shared
from openultrasast.hunt.annotations.asked_subject import _Asked
from openultrasast.model.specs import DominanceSpec, TaintSpec

from .census_image import (
    CensusImageValidationError,
    _compare_route_result,
    _failure_for,
    _native_php,
    _preflight,
    _print_record,
    _verified_image,
    validate_route,
)
from .census_image_audit import audited_runner

_IMAGE_ID = __import__("re").compile(r"sha256:[0-9a-f]{64}")
_FIXTURES: dict[str, tuple[str, str, dict[str, bytes]]] = {
    "python-fallback": (
        "python",
        "app.py",
        {
            "app.py": b"from support import clean\n\ndef read(name: str) -> str:\n    return clean(name)\n",
            "support.py": b"def clean(name: str) -> str:\n    return name.strip()\n",
        },
    ),
    "java-parse": (
        "java",
        "App.java",
        {
            "App.java": b"class App { String read(String name) { return Support.clean(name); } }\n",
            "Support.java": b"class Support { static String clean(String name) { return name.trim(); } }\n",
        },
    ),
    "java-direct-fallback": (
        "java",
        "App.java",
        {
            "App.java": b"class App { String read(String name) { return Support.clean(name); } }\n",
            "Support.java": b"class Support { static String clean(String name) { return name.trim(); } }\n",
        },
    ),
    "c-parse": (
        "c",
        "app.c",
        {
            "app.c": b"extern int clean(int value);\nint read_value(int value) { return clean(value); }\n",
            "support.c": b"int clean(int value) { return value < 0 ? 0 : value; }\n",
        },
    ),
    "c-direct-fallback": (
        "c",
        "app.c",
        {
            "app.c": b"extern int clean(int value);\nint read_value(int value) { return clean(value); }\n",
            "support.c": b"int clean(int value) { return value < 0 ? 0 : value; }\n",
        },
    ),
    "cpp-parse": (
        "c_cpp",
        "app.cpp",
        {
            "app.cpp": b"extern int clean(int value);\nint read_value(int value) { return clean(value); }\n",
            "support.cpp": b"int clean(int value) { return value < 0 ? 0 : value; }\n",
        },
    ),
    "cpp-direct-fallback": (
        "c_cpp",
        "app.cpp",
        {
            "app.cpp": b"extern int clean(int value);\nint read_value(int value) { return clean(value); }\n",
            "support.cpp": b"int clean(int value) { return value < 0 ? 0 : value; }\n",
        },
    ),
}
PARSE_FIXTURE_BYTES_BY_ROUTE = {route: len(files[proof]) for route, (_, proof, files) in _FIXTURES.items()}
EXPECTED_MEMBERS_BY_ROUTE = {route: set(files) for route, (_, _, files) in _FIXTURES.items()}
_FALLBACK_ROUTES = frozenset(route for route in _FIXTURES if route.endswith("direct-fallback"))


def unchanged_question_payloads() -> dict[str, dict[str, object]]:
    """Return the representative E0 request pair frozen by this validation task."""
    taint = TaintSpec(
        family="path",
        language="validation",
        sources=("request.args",),
        sinks=("Path.read_text",),
        sanitizers=("safe_path",),
        route_registrars=("Router.get",),
    )
    dominance = DominanceSpec(
        family="access_control",
        language="validation",
        operations=("Repository.read",),
        dischargers=("require_auth",),
    )
    asked = _Asked("app.py", "read", 1, 2)
    payloads = shared._requests(taint, dominance, asked, language="validation")
    return cast(dict[str, dict[str, object]], json.loads(json.dumps(payloads, sort_keys=True)))


def validate_parse_route(route: Mapping[str, object]) -> None:
    """Apply the shared evidence audit plus whole-repository membership checks."""
    validate_route(route)
    carried = route.get("carried")
    expected = route.get("expected_members")
    if not isinstance(carried, Mapping) or not isinstance(expected, list):
        raise CensusImageValidationError("whole_repository_membership")
    names = carried.get("file_names")
    if not isinstance(names, list) or not set(expected).issubset(names):
        raise CensusImageValidationError("whole_repository_membership")


@contextmanager
def _route_frontends(route: str):  # type: ignore[no-untyped-def]
    """Hide only Python's direct launcher so the allowed named parse fallback runs."""
    original = backend_module.shutil.which
    if route != "python-fallback":
        yield
        return

    shutil_module: Any = backend_module.shutil
    hidden = lambda name, *args, **kwargs: None if name == "pysrc2cpg" else original(name, *args, **kwargs)  # noqa: E731
    shutil_module.which = hidden
    try:
        yield
    finally:
        shutil_module.which = original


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
    overlays: list[tuple[Path, Any]] = []
    runner = audited_runner(route, root, processes, overlays, force_parse_failure=route in _FALLBACK_ROUTES)
    backend = JoernBackend(runner=runner, falls_back_to_raw_graph=False)
    started = time.monotonic()
    with _route_frontends(route):
        result = backend.build(root, language=language)
    build_seconds = time.monotonic() - started
    if result is None or result.build_evidence is None:
        failure = backend.last_evidence_failure or backend.last_failure or "no graph/evidence"
        raise CensusImageValidationError(f"{route}_build_failed:{failure}")
    try:
        record = _compare_route_result(route, backend, result, build_seconds, preflight, processes, overlays)
        record["route_mode"] = "direct-fallback" if route in _FALLBACK_ROUTES else "parse"
        record["expected_members"] = sorted(EXPECTED_MEMBERS_BY_ROUTE[route])
        validate_parse_route(record)
        return record
    finally:
        if result.cleanup is not None:
            result.cleanup()


def _query_ceiling() -> dict[str, object]:
    previous = os.environ.pop(QUERY_TIMEOUT_ENV, None)
    try:
        default = JoernBackend().query_timeout
        os.environ[QUERY_TIMEOUT_ENV] = "300"
        configured = JoernBackend().query_timeout
        os.environ[QUERY_TIMEOUT_ENV] = "301"
        custom = JoernBackend().query_timeout
    finally:
        if previous is None:
            os.environ.pop(QUERY_TIMEOUT_ENV, None)
        else:
            os.environ[QUERY_TIMEOUT_ENV] = previous
    return {
        "default_seconds": default,
        "configured_300_seconds": configured,
        "configured_custom_seconds": custom,
        "environment": QUERY_TIMEOUT_ENV,
    }


def _evidence_refusal(parent: Path) -> dict[str, str]:
    negative_parent = parent / "negative"
    negative_parent.mkdir()
    root, language, proof = _write_fixture(negative_parent, "c-parse")
    refusal_root = parent / "evidence-refusal"
    root.rename(refusal_root)
    proof = refusal_root / proof.name
    _preflight("c-evidence-refusal", proof)
    processes: list[dict[str, object]] = []
    overlays: list[tuple[Path, Any]] = []
    runner = audited_runner("c-evidence-refusal", refusal_root, processes, overlays, refuse_overlay_evidence=True)
    backend = JoernBackend(runner=runner, falls_back_to_raw_graph=False)
    result = backend.build(refusal_root, language=language)
    if result is not None or backend.last_evidence_failure is None:
        raise CensusImageValidationError("evidence_refusal_was_accepted")
    kinds = [str(process["kind"]) for process in processes]
    if "c2cpg.sh" in kinds:
        raise CensusImageValidationError("fallback_after_evidence_refusal")
    return {"evidence_refusal": backend.last_evidence_failure.code, "fallback_after_evidence_refusal": "not_started"}


def _negative_cases(route: Mapping[str, object], parent: Path) -> dict[str, str]:
    mutations = {
        "fast_runtime": lambda item: item.update(build_seconds=0.01),
        "missing_evidence": lambda item: item["reference"].pop("calls"),
        "mismatched_evidence": lambda item: item["reference"].update(methods=999),
        "standalone_census": lambda item: item["processes"][-1].update(phase="build"),
        "zero_proof": lambda item: item["build_evidence"].update(input_proof_bytes=0),
    }
    failures = {name: _failure_for(route, mutation) for name, mutation in mutations.items()}
    return {**_evidence_refusal(parent), **failures}


def run() -> dict[str, object]:
    docker_id = os.environ.get("OUSAST_VALIDATION_IMAGE_ID", "")
    if _IMAGE_ID.fullmatch(docker_id) is None:
        raise CensusImageValidationError("missing_image_identity")
    image = _verified_image(
        docker_id,
        running_path=Path(__file__).resolve(),
        extra_programs=("javasrc2cpg", "c2cpg.sh"),
    )
    with tempfile.TemporaryDirectory(prefix="ousast-census-parse-", dir="/var/tmp") as scratch:
        parent = Path(scratch)
        routes = [_measure_route(parent, route) for route in _FIXTURES]
        negatives = _negative_cases(routes[0], parent)
    return {
        "status": "passed",
        "image": image,
        "native_environment": {"php": _native_php()},
        "routes": routes,
        "query_semantics": {"payloads": unchanged_question_payloads(), "ceiling": _query_ceiling()},
        "negative_cases": negatives,
    }


def main() -> int:
    try:
        record = run()
    except Exception as error:  # noqa: BLE001 - command boundary records every instrument failure
        _print_record({"status": "failed", "error": f"{type(error).__name__}: {error}"})
        return 1
    _print_record(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

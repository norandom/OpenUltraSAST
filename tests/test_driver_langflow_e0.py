"""Governed one-case E0 replay for engine-change-scoped-analysis task 6.4."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from benchmarks.driver.langflow_e0 import (
    ASKED_BYTES,
    ASKED_PATH,
    CASE_ID,
    HEAD,
    GovernedReplayError,
    docker_command,
    govern_record,
    preflight_source,
    validate_governed_record,
)


def _session() -> dict[str, object]:
    return {
        "build_language": "python",
        "rows": 1,
        "answered_from_store": 0,
        "started": True,
        "startup_seconds": 20.0,
        "query_seconds": 2.0,
        "exit_statuses": [0],
        "source_bytes": 100,
        "causes": {"answered": 1},
        "input_proof_path": "app.py",
        "input_proof_bytes": 10,
        "graph_bytes": 1000,
        "questions_started": 2,
        "questions_answered": 2,
    }


def _record() -> dict[str, object]:
    return {
        "census_contract_version": "1",
        "book": {"digest": "ab" * 32},
        "changes": [{"case_id": CASE_ID, "rows": [], "sessions": [_session()]}],
        "summary": {},
        "engine_processes": {"total": 4},
        "governance": {
            "status": "passed",
            "phase": "row_questions_answered",
            "case_id": CASE_ID,
            "head": HEAD,
            "asked_path": ASKED_PATH,
            "preflight_bytes": ASKED_BYTES,
            "query_ceiling_seconds": 300,
            "standalone_census_processes": 0,
            "bounded_log_bytes": 65536,
        },
    }


def test_frozen_source_preflight_opens_and_records_exact_bytes(tmp_path: Path) -> None:
    source = tmp_path / ASKED_PATH
    source.parent.mkdir(parents=True)
    source.write_bytes(b"x" * ASKED_BYTES)

    assert preflight_source(tmp_path) == {"path": ASKED_PATH, "bytes": ASKED_BYTES}

    source.write_bytes(b"x" * (ASKED_BYTES - 1))
    with pytest.raises(GovernedReplayError, match="preflight_size_mismatch"):
        preflight_source(tmp_path)


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda record: record["governance"].update(standalone_census_processes=1), "standalone_census_started"),
        (lambda record: record["changes"][0]["sessions"][0].update(input_proof_bytes=0), "nonpositive_input_proof"),
        (lambda record: record["changes"][0]["sessions"][0].update(source_bytes=0), "nonpositive_source_bytes"),
        (lambda record: record["changes"][0]["sessions"][0].update(graph_bytes=0), "nonpositive_graph_bytes"),
        (lambda record: record["changes"][0]["sessions"][0].update(questions_answered=1), "questions_unanswered"),
        (lambda record: record["changes"][0]["sessions"][0].update(startup_seconds=0.1), "implausible_startup"),
        (lambda record: record["engine_processes"].update(total=0), "zero_engine_invocations"),
    ],
)
def test_governed_record_fails_at_the_exact_incomplete_phase(mutate, reason: str) -> None:  # type: ignore[no-untyped-def]
    record = deepcopy(_record())
    mutate(record)

    with pytest.raises(GovernedReplayError, match=f"^{reason}$"):
        validate_governed_record(record)


def test_governed_record_accepts_positive_answered_evidence() -> None:
    validate_governed_record(_record())


def test_governed_record_publishes_an_unanswered_run_as_a_valid_failure() -> None:
    record = _record()
    record["changes"][0]["sessions"][0].update(  # type: ignore[index]
        questions_started=1,
        questions_answered=0,
        causes={"engine_timeout": 1},
    )

    assert govern_record(record) == "questions_unanswered"
    assert record["governance"]["status"] == "failed"  # type: ignore[index]
    assert record["governance"]["phase"] == "questions_unanswered"  # type: ignore[index]
    validate_governed_record(record)


def test_docker_command_pins_the_immutable_image_and_unchanged_ceiling() -> None:
    image = "sha256:" + "cd" * 32
    command = docker_command(image, Path("/repos/langflow-ai__langflow"), Path("/out"), "ef" * 32)
    rendered = " ".join(command)

    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--memory") + 1] == "4g"
    assert "OPENULTRASAST_CPG_QUERY_TIMEOUT=300" in command
    assert f"OUSAST_ENGINE_IMAGE_DIGEST={'ef' * 32}" in command
    assert image in command
    assert "benchmarks.driver.langflow_e0" in command
    assert "dspy" not in rendered.lower() and "e1" not in rendered.lower()

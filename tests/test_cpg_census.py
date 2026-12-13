"""The build-census wire contract is complete, immutable and route-independent."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError

import pytest

from openultrasast.cpg.census import (
    CENSUS_BEGIN,
    CENSUS_CONTRACT_VERSION,
    CENSUS_END,
    BuildCensus,
    BuildEvidence,
    BuildInputProof,
    CensusContractError,
    aggregate_build_censuses,
    parse_build_census,
)


def _document(**changed: object) -> dict[str, object]:
    document: dict[str, object] = {
        "contract_version": CENSUS_CONTRACT_VERSION,
        "files": "3",
        "methods": "12",
        "calls": "31",
        "file_names": ["src/a.py", "src/b.py", "<unknown>"],
        "overlays": "base,controlflow,ossdataflow",
        "maxHeapMB": "4096",
    }
    document.update(changed)
    return document


def _body(document: object | None = None) -> str:
    payload = _document() if document is None else document
    return f"joern banner\n{CENSUS_BEGIN}\n{json.dumps(payload)}\n{CENSUS_END}\njoern>"


def _census(name: str, *, files: int = 1, overlays: tuple[str, ...] = ("base",), heap: int = 4096) -> BuildCensus:
    return BuildCensus(files, 2, 3, (name,), overlays, heap)


def test_complete_fenced_payload_becomes_an_immutable_single_graph_census() -> None:
    census = parse_build_census(_body())

    assert census == BuildCensus(
        files=3,
        methods=12,
        calls=31,
        file_names=("src/a.py", "src/b.py", "<unknown>"),
        overlays=("base", "controlflow", "ossdataflow"),
        max_heap_mb=4096,
        shards=1,
    )
    with pytest.raises(FrozenInstanceError):
        census.files = 4  # type: ignore[misc]


@pytest.mark.parametrize(
    "body",
    (
        json.dumps(_document()),
        f"{CENSUS_BEGIN}\n{json.dumps(_document())}",
        f"{json.dumps(_document())}\n{CENSUS_END}",
        f"{CENSUS_END}\n{json.dumps(_document())}\n{CENSUS_BEGIN}",
        f"{CENSUS_BEGIN}\n{json.dumps(_document())}\n{CENSUS_END}\n{CENSUS_BEGIN}\n{json.dumps(_document())}\n{CENSUS_END}",
    ),
)
def test_payload_requires_exactly_one_ordered_fence_pair(body: str) -> None:
    with pytest.raises(CensusContractError) as raised:
        parse_build_census(body)

    assert raised.value.code == "missing_fence"


@pytest.mark.parametrize("missing", tuple(_document()))
def test_every_wire_field_is_required(missing: str) -> None:
    document = _document()
    del document[missing]

    with pytest.raises(CensusContractError) as raised:
        parse_build_census(_body(document))

    assert raised.value.code == "missing_field"
    assert missing in raised.value.detail


@pytest.mark.parametrize("field", ("files", "methods", "calls", "maxHeapMB"))
@pytest.mark.parametrize("value", (0, "", "-1", "1.5", " 1", "one"))
def test_counts_and_heap_are_ascii_decimal_strings(field: str, value: object) -> None:
    with pytest.raises(CensusContractError) as raised:
        parse_build_census(_body(_document(**{field: value})))

    assert raised.value.code == "invalid_value"


def test_counts_may_be_zero_but_heap_must_be_positive() -> None:
    census = parse_build_census(_body(_document(files="0", methods="0", calls="0", file_names=[])))
    assert (census.files, census.methods, census.calls) == (0, 0, 0)

    with pytest.raises(CensusContractError) as raised:
        parse_build_census(_body(_document(maxHeapMB="0")))
    assert raised.value.code == "invalid_value"


@pytest.mark.parametrize("names", ("src/a.py", [""], ["src/a.py", 3]))
def test_file_names_are_an_array_of_nonempty_strings(names: object) -> None:
    with pytest.raises(CensusContractError) as raised:
        parse_build_census(_body(_document(file_names=names)))

    assert raised.value.code == "invalid_value"


@pytest.mark.parametrize("overlays", (("base",), "base,,ossdataflow", ",base", "base,"))
def test_overlays_are_a_comma_separated_string_without_empty_members(overlays: object) -> None:
    with pytest.raises(CensusContractError) as raised:
        parse_build_census(_body(_document(overlays=overlays)))

    assert raised.value.code == "invalid_value"


def test_empty_overlay_evidence_is_represented_by_an_empty_tuple() -> None:
    assert parse_build_census(_body(_document(overlays=""))).overlays == ()


def test_contract_version_must_match_the_supported_identity() -> None:
    with pytest.raises(CensusContractError) as raised:
        parse_build_census(_body(_document(contract_version="2")))

    assert raised.value.code == "version_mismatch"


@pytest.mark.parametrize(
    ("document", "code"),
    (
        ("not json", "malformed_payload"),
        (["not", "an", "object"], "malformed_payload"),
        ({**_document(), "extra": "field"}, "invalid_value"),
    ),
)
def test_payload_must_be_one_exact_json_object(document: object, code: str) -> None:
    body = f"{CENSUS_BEGIN}\n{document if isinstance(document, str) else json.dumps(document)}\n{CENSUS_END}"
    with pytest.raises(CensusContractError) as raised:
        parse_build_census(body)
    assert raised.value.code == code


def test_contract_errors_have_a_closed_code_and_bounded_detail() -> None:
    error = CensusContractError("invalid_value", "x" * 300)
    assert error.code == "invalid_value"
    assert len(error.detail) == 200
    assert str(error) == f"invalid_value: {'x' * 200}"

    with pytest.raises(ValueError, match="unsupported census contract error code"):
        CensusContractError("new_code", "detail")


def test_contract_error_removes_an_explicit_scratch_root_before_bounding_detail() -> None:
    scratch_root = "/tmp/ousast-session-private"
    error = CensusContractError(
        "source_unreadable",
        f"could not read {scratch_root}/checkout/src/app.py: {'x' * 300}",
        scratch_root=scratch_root,
    )

    assert scratch_root not in error.detail
    assert scratch_root not in str(error)
    assert "checkout/src/app.py" in error.detail
    assert len(error.detail) == 200


@pytest.mark.parametrize(
    "census",
    (
        lambda: BuildCensus(-1, 0, 0, (), (), 1),
        lambda: BuildCensus(0, -1, 0, (), (), 1),
        lambda: BuildCensus(0, 0, -1, (), (), 1),
        lambda: BuildCensus(0, 0, 0, ("",), (), 1),
        lambda: BuildCensus(0, 0, 0, (), ("",), 1),
        lambda: BuildCensus(0, 0, 0, (), (), 0),
        lambda: BuildCensus(0, 0, 0, (), (), 1, 0),
    ),
)
def test_direct_census_construction_enforces_value_invariants(census: object) -> None:
    with pytest.raises(CensusContractError) as raised:
        census()  # type: ignore[operator]
    assert raised.value.code == "invalid_value"


def test_input_proof_and_evidence_enforce_positive_bound_values() -> None:
    census = _census("src/a.py")
    proof = BuildInputProof("src/a.py", 10)
    evidence = BuildEvidence(census, proof, source_bytes=30, graph_bytes=100, contract_version=CENSUS_CONTRACT_VERSION)
    assert evidence.input == proof

    invalid = (
        lambda: BuildInputProof("", 10),
        lambda: BuildInputProof("src/a.py", 0),
        lambda: BuildEvidence(census, proof, 9, 100, CENSUS_CONTRACT_VERSION),
        lambda: BuildEvidence(census, proof, 30, 0, CENSUS_CONTRACT_VERSION),
        lambda: BuildEvidence(census, BuildInputProof("other.py", 1), 30, 100, CENSUS_CONTRACT_VERSION),
    )
    for construct in invalid:
        with pytest.raises(CensusContractError) as raised:
            construct()
        assert raised.value.code == "invalid_value"

    with pytest.raises(CensusContractError) as raised:
        BuildEvidence(census, proof, 30, 100, "2")
    assert raised.value.code == "version_mismatch"


def test_aggregation_sums_counts_and_stably_deduplicates_names() -> None:
    first = BuildCensus(2, 4, 6, ("b.py", "shared.py"), ("base", "ossdataflow"), 4096)
    second = BuildCensus(2, 5, 7, ("a.py", "shared.py"), ("base", "ossdataflow"), 4096)

    aggregate = aggregate_build_censuses((first, second))

    assert aggregate == BuildCensus(
        files=4,
        methods=9,
        calls=13,
        file_names=("b.py", "shared.py", "a.py"),
        overlays=("base", "ossdataflow"),
        max_heap_mb=4096,
        shards=2,
    )


def test_one_complete_shard_retains_its_values_and_reports_one_shard() -> None:
    census = _census("one.py")
    assert aggregate_build_censuses((census,)) == census


@pytest.mark.parametrize(
    "censuses",
    (
        (),
        (BuildCensus(0, 0, 0, (), ("base",), 4096),),
        (_census("a.py"), _census("b.py", overlays=("different",))),
        (_census("a.py"), _census("b.py", heap=2048)),
        (_census("a.py"), None),
        (BuildCensus(1, 2, 3, ("a.py",), ("base",), 4096, shards=2),),
    ),
)
def test_partial_or_inconsistent_shards_are_rejected(censuses: object) -> None:
    with pytest.raises(CensusContractError) as raised:
        aggregate_build_censuses(censuses)  # type: ignore[arg-type]
    assert raised.value.code == "partial_shard"

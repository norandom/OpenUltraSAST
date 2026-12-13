"""Immutable evidence produced while a Code Property Graph is prepared."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import InitVar, dataclass
from typing import NoReturn

CENSUS_CONTRACT_VERSION = "1"
CENSUS_BEGIN = "---OUSAST-CPG-BEGIN---"
CENSUS_END = "---OUSAST-CPG-END---"

_WIRE_FIELDS = frozenset({"contract_version", "files", "methods", "calls", "file_names", "overlays", "maxHeapMB"})
_ERROR_CODES = frozenset(
    {
        "missing_fence",
        "malformed_payload",
        "missing_field",
        "invalid_value",
        "version_mismatch",
        "source_path_escape",
        "source_unreadable",
        "saved_graph_missing",
        "partial_shard",
    }
)
_DECIMAL = re.compile(r"[0-9]+")
_DETAIL_LIMIT = 200


def _bounded_detail(detail: object, scratch_root: str | os.PathLike[str] | None) -> str:
    text = " ".join(str(detail).splitlines())
    if scratch_root is not None:
        prefix = os.fspath(scratch_root).rstrip("/\\")
        if prefix and prefix not in {"/", "\\"}:
            text = text.replace(f"{prefix}/", "").replace(f"{prefix}\\", "").replace(prefix, "<scratch>")
    return text[:_DETAIL_LIMIT]


@dataclass(frozen=True)
class CensusContractError(Exception):
    """One closed, bounded reason that build evidence cannot be accepted."""

    code: str
    detail: str
    scratch_root: InitVar[str | os.PathLike[str] | None] = None

    def __post_init__(self, scratch_root: str | os.PathLike[str] | None) -> None:
        if self.code not in _ERROR_CODES:
            raise ValueError(f"unsupported census contract error code: {self.code}")
        detail = _bounded_detail(self.detail, scratch_root)
        object.__setattr__(self, "detail", detail)
        Exception.__init__(self, f"{self.code}: {detail}")

    def __str__(self) -> str:
        return f"{self.code}: {self.detail}"


def _refuse(code: str, detail: str) -> NoReturn:
    raise CensusContractError(code, detail)


def _integer(value: object, field: str, *, positive: bool = False) -> int:
    if not isinstance(value, str) or _DECIMAL.fullmatch(value) is None:
        _refuse("invalid_value", f"{field} must be an ASCII decimal string")
    number = int(value)
    if positive and number == 0:
        _refuse("invalid_value", f"{field} must be positive")
    return number


def _nonnegative(value: object, field: str) -> None:
    if type(value) is not int or value < 0:
        _refuse("invalid_value", f"{field} must be a nonnegative integer")


def _positive(value: object, field: str) -> None:
    if type(value) is not int or value <= 0:
        _refuse("invalid_value", f"{field} must be a positive integer")


def _strings(value: object, field: str, *, allow_empty: bool) -> None:
    if not isinstance(value, tuple) or any(not isinstance(item, str) or not item for item in value):
        _refuse("invalid_value", f"{field} must be a tuple of nonempty strings")
    if not allow_empty and not value:
        _refuse("invalid_value", f"{field} must not be empty")


@dataclass(frozen=True)
class BuildCensus:
    """The complete graph facts shared by single and aggregate build routes."""

    files: int
    methods: int
    calls: int
    file_names: tuple[str, ...]
    overlays: tuple[str, ...]
    max_heap_mb: int
    shards: int = 1

    def __post_init__(self) -> None:
        _nonnegative(self.files, "files")
        _nonnegative(self.methods, "methods")
        _nonnegative(self.calls, "calls")
        _strings(self.file_names, "file_names", allow_empty=True)
        _strings(self.overlays, "overlays", allow_empty=True)
        _positive(self.max_heap_mb, "max_heap_mb")
        _positive(self.shards, "shards")


@dataclass(frozen=True)
class BuildInputProof:
    """One included source that the backend opened successfully."""

    path: str
    bytes_read: int

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path:
            _refuse("invalid_value", "input proof path must be a nonempty string")
        _positive(self.bytes_read, "input proof bytes")


@dataclass(frozen=True)
class BuildEvidence:
    """Fresh runtime evidence bound to the final graph used by later questions."""

    census: BuildCensus
    input: BuildInputProof
    source_bytes: int
    graph_bytes: int
    contract_version: str

    def __post_init__(self) -> None:
        if not isinstance(self.census, BuildCensus) or not isinstance(self.input, BuildInputProof):
            _refuse("invalid_value", "build evidence requires a census and input proof")
        _positive(self.source_bytes, "source_bytes")
        _positive(self.graph_bytes, "graph_bytes")
        if self.source_bytes < self.input.bytes_read:
            _refuse("invalid_value", "source_bytes must include the input proof bytes")
        if self.input.path == "<unknown>" or self.input.path not in self.census.file_names:
            _refuse("invalid_value", "input proof path must name a real census source")
        if self.contract_version != CENSUS_CONTRACT_VERSION:
            _refuse("version_mismatch", f"unsupported census contract version {self.contract_version!r}")


def _fenced_payload(body: str) -> str:
    if not isinstance(body, str):
        _refuse("malformed_payload", "census output must be text")
    lines = body.splitlines()
    begins = [index for index, line in enumerate(lines) if line.strip() == CENSUS_BEGIN]
    ends = [index for index, line in enumerate(lines) if line.strip() == CENSUS_END]
    if len(begins) != 1 or len(ends) != 1 or begins[0] >= ends[0]:
        _refuse("missing_fence", "census output must contain exactly one ordered fence pair")
    payload = "\n".join(lines[begins[0] + 1 : ends[0]]).strip()
    if not payload:
        _refuse("malformed_payload", "census fence contains no JSON payload")
    return payload


def _wire_document(body: str) -> Mapping[str, object]:
    try:
        document = json.loads(_fenced_payload(body))
    except json.JSONDecodeError as error:
        _refuse("malformed_payload", f"census payload is not JSON: {error.msg}")
    if not isinstance(document, Mapping):
        _refuse("malformed_payload", "census payload must be a JSON object")
    missing = sorted(_WIRE_FIELDS - set(document))
    if missing:
        _refuse("missing_field", f"census payload is missing {', '.join(missing)}")
    extra = sorted(set(document) - _WIRE_FIELDS)
    if extra:
        _refuse("invalid_value", f"census payload has unexpected fields: {', '.join(extra)}")
    return document


def _file_names(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(name, str) or not name for name in value):
        _refuse("invalid_value", "file_names must be an array of nonempty strings")
    return tuple(value)


def _overlays(value: object) -> tuple[str, ...]:
    if not isinstance(value, str):
        _refuse("invalid_value", "overlays must be a comma-separated string")
    if not value:
        return ()
    overlays = tuple(value.split(","))
    if any(not overlay for overlay in overlays):
        _refuse("invalid_value", "overlays must not contain empty members")
    return overlays


def parse_build_census(body: str, *, shards: int = 1) -> BuildCensus:
    """Parse one exact fenced wire payload into the immutable census contract."""

    document = _wire_document(body)
    version = document["contract_version"]
    if version != CENSUS_CONTRACT_VERSION:
        _refuse("version_mismatch", f"unsupported census contract version {version!r}")
    return BuildCensus(
        files=_integer(document["files"], "files"),
        methods=_integer(document["methods"], "methods"),
        calls=_integer(document["calls"], "calls"),
        file_names=_file_names(document["file_names"]),
        overlays=_overlays(document["overlays"]),
        max_heap_mb=_integer(document["maxHeapMB"], "maxHeapMB", positive=True),
        shards=shards,
    )


def aggregate_build_censuses(censuses: Sequence[BuildCensus]) -> BuildCensus:
    """Combine complete per-graph censuses without claiming cross-shard query safety."""

    try:
        shards = tuple(censuses)
    except TypeError:
        _refuse("partial_shard", "census shards must be a sequence")
    if not shards:
        _refuse("partial_shard", "at least one complete census shard is required")
    if any(not isinstance(census, BuildCensus) or census.shards != 1 or not census.file_names for census in shards):
        _refuse("partial_shard", "every shard must provide one complete census with file names")
    first = shards[0]
    if any(census.overlays != first.overlays or census.max_heap_mb != first.max_heap_mb for census in shards[1:]):
        _refuse("partial_shard", "all shards must report identical overlays and worker heap")
    file_names = tuple(dict.fromkeys(name for census in shards for name in census.file_names))
    return BuildCensus(
        files=sum(census.files for census in shards),
        methods=sum(census.methods for census in shards),
        calls=sum(census.calls for census in shards),
        file_names=file_names,
        overlays=first.overlays,
        max_heap_mb=first.max_heap_mb,
        shards=len(shards),
    )


__all__ = [
    "CENSUS_BEGIN",
    "CENSUS_CONTRACT_VERSION",
    "CENSUS_END",
    "BuildCensus",
    "BuildEvidence",
    "BuildInputProof",
    "CensusContractError",
    "aggregate_build_censuses",
    "parse_build_census",
]

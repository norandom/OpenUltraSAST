"""Checks for the versioned hunter table."""

import builtins
import json

import pytest

from openultrasast.hunt.annotations import shared
from openultrasast.hunt.table import SCHEMA_VERSION, FeatureTable

_JOERN_EVIDENCE = {
    "provenance.joern.input_proof_path": "app.py",
    "provenance.joern.input_proof_bytes": 10,
    "provenance.joern.graph_bytes": 20,
    "provenance.joern.questions_started": 2,
    "provenance.joern.questions_answered": 1,
}


def row(label=1):
    return {
        "change_id": "c",
        "repo": "r",
        "head": "h",
        "path": "app.py",
        "line": 1,
        "kind": "vulnerability",
        "fold": 0,
        "label": label,
        "family": "injection",
        "fix_span": [1, 3],
        "label_ref": "case",
        "verification": None,
        "feature.diff.distance": 0,
        "provenance.diff.ok": True,
        "provenance.diff.reason": None,
        "provenance.diff.version": "1",
        "provenance.diff.bytes_read": 10,
    }


def joern_row(version: str | None, *, evidence: dict[str, object] | None = None) -> dict[str, object]:
    return {
        **row(),
        "feature.joern.flows": ["flow"],
        "feature.joern.dominance": ["dom"],
        "provenance.joern.ok": True,
        "provenance.joern.reason": None,
        "provenance.joern.version": version,
        "provenance.joern.bytes_read": 10,
        "provenance.joern.image_digest": "sha256:" + "ab" * 32,
        "provenance.joern.joern_version": "4.0.625",
        "provenance.joern.exit_status": 0,
        "provenance.joern.startup_seconds": 1.0,
        "provenance.joern.query_seconds": 0.5,
        "provenance.joern.cache": "stored",
        "provenance.joern.cache_key": "key",
        **(evidence or {}),
    }


def test_round_trip_digest_and_mask(tmp_path):
    table = FeatureTable([row(), row(None), row(0)])
    path = tmp_path / "table.jsonl"
    table.write_jsonl(path)
    restored = FeatureTable.read_jsonl(path)
    assert restored.rows == table.rows
    assert restored.digest() == table.digest()
    assert SCHEMA_VERSION == 1
    assert len(table.labelled().rows) == 2
    masked = table.mask(["diff"])
    assert masked.masked == ("diff",)
    assert masked.feature_columns() == []
    assert table.feature_columns() == ["feature.diff.distance"]
    assert masked.digest() != table.digest()
    masked.write_jsonl(path)
    assert FeatureTable.read_jsonl(path).masked == ("diff",)
    assert table.mask(["feature.diff.distance"]).feature_columns() == []
    assert table.digest() == FeatureTable([dict(reversed(list(row().items()))), row(None), row(0)]).digest()


@pytest.mark.parametrize("extra", [{"unknown": 1}, {"feature.diff.typo": 1}, {"provenance.diff.secret": 1}])
def test_unknown_columns_rejected(extra):
    with pytest.raises(ValueError):
        FeatureTable([{**row(), **extra}])


def test_missing_provenance_rejected():
    data = row()
    del data["provenance.diff.ok"]
    with pytest.raises(ValueError, match="provenance"):
        FeatureTable([data])


def test_schema_version_and_empty_table(tmp_path):
    path = tmp_path / "table.jsonl"
    FeatureTable([]).write_jsonl(path)
    assert FeatureTable.read_jsonl(path).rows == []
    path.write_text(json.dumps({"schema_version": 99, "masked": []}) + "\n")
    with pytest.raises(ValueError, match="schema"):
        FeatureTable.read_jsonl(path)


def test_current_joern_row_requires_the_complete_typed_evidence_set():
    FeatureTable([joern_row(shared.JOERN_VERSION, evidence=_JOERN_EVIDENCE)])
    assert SCHEMA_VERSION == 1


@pytest.mark.parametrize("missing", _JOERN_EVIDENCE)
def test_current_joern_row_rejects_each_missing_evidence_field(missing):
    evidence = {name: value for name, value in _JOERN_EVIDENCE.items() if name != missing}
    with pytest.raises(ValueError, match="joern evidence"):
        FeatureTable([joern_row(shared.JOERN_VERSION, evidence=evidence)])


def test_legacy_joern_row_without_new_evidence_still_reads_from_schema_v1(tmp_path):
    path = tmp_path / "legacy.jsonl"
    lines = [{"schema_version": 1, "masked": []}, joern_row("6")]
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n")
    assert FeatureTable.read_jsonl(path).rows == [joern_row("6")]
    FeatureTable([joern_row("6", evidence=_JOERN_EVIDENCE)])


def test_legacy_joern_row_rejects_partial_optional_evidence():
    with pytest.raises(ValueError, match="joern evidence"):
        FeatureTable([joern_row("6", evidence={"provenance.joern.graph_bytes": 20})])


@pytest.mark.parametrize("version", ["07", "8", "future", None])
def test_only_an_older_joern_producer_may_omit_the_evidence_set(version):
    with pytest.raises(ValueError, match="joern producer version"):
        FeatureTable([joern_row(version)])


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("input_proof_path", 3),
        ("input_proof_bytes", True),
        ("input_proof_bytes", -1),
        ("graph_bytes", -1),
        ("questions_started", -1),
        ("questions_answered", -1),
    ],
)
def test_complete_joern_evidence_rejects_wrong_types_and_negative_counts(name, value):
    evidence = {**_JOERN_EVIDENCE, f"provenance.joern.{name}": value}
    with pytest.raises(ValueError, match="joern evidence"):
        FeatureTable([joern_row(shared.JOERN_VERSION, evidence=evidence)])


def test_joern_evidence_rejects_more_answers_than_started():
    evidence = {**_JOERN_EVIDENCE, "provenance.joern.questions_started": 1, "provenance.joern.questions_answered": 2}
    with pytest.raises(ValueError, match="joern evidence"):
        FeatureTable([joern_row(shared.JOERN_VERSION, evidence=evidence)])


def test_pandas_is_optional(monkeypatch):
    real_import = builtins.__import__

    def importing(name, *args, **kwargs):
        if name == "pandas":
            raise ImportError("missing")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", importing)
    with pytest.raises(RuntimeError, match="pandas.*hunt"):
        FeatureTable([row()]).to_pandas()

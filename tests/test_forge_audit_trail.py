from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from forge_audit import AuditTrail


def trail_with(tmp_path: Path) -> AuditTrail:
    trail = AuditTrail(tmp_path / "trail.jsonl")
    trail.record(
        kind="model_change",
        model_version="gpt-4o-mini@2026-01",
        dimension="Functional",
        summary="promoted model",
        artifact="deployment.yaml",
        timestamp="2026-11-01T10:00:00+00:00",
    )
    trail.record(
        kind="evaluation",
        model_version="gpt-4o-mini@2026-01",
        dimension="Security",
        summary="guardrail suite",
        artifact="evaluation/run.json",
        timestamp="2026-11-02T10:00:00+00:00",
    )
    trail.record(
        kind="incident",
        model_version="gpt-4o@2026-02",
        dimension="Operational",
        summary="provider outage",
        artifact="incident-17.md",
        timestamp="2026-11-03T10:00:00+00:00",
    )
    return trail


def test_records_are_chained_and_verify(tmp_path: Path) -> None:
    trail = trail_with(tmp_path)
    entries = trail.entries()

    assert [entry.kind for entry in entries] == ["model_change", "evaluation", "incident"]
    assert entries[1].prev == entries[0].hash
    trail.verify()


def test_filters_by_model_version_dimension_and_date(tmp_path: Path) -> None:
    trail = trail_with(tmp_path)

    assert [e.kind for e in trail.entries(model_version="gpt-4o-mini@2026-01")] == [
        "model_change",
        "evaluation",
    ]
    assert [e.kind for e in trail.entries(dimension="Security")] == ["evaluation"]
    assert [e.kind for e in trail.entries(start="2026-11-02", end="2026-11-02T23:59:59+00:00")] == [
        "evaluation"
    ]


def test_tampering_or_truncation_fails_verify(tmp_path: Path) -> None:
    trail = trail_with(tmp_path)
    lines = trail.path.read_text().splitlines()
    tampered = json.loads(lines[0])
    tampered["summary"] = "edited"
    trail.path.write_text("\n".join([json.dumps(tampered, sort_keys=True), *lines[1:]]) + "\n")
    with pytest.raises(ValueError, match="hash mismatch"):
        trail.verify()

    trail = trail_with(tmp_path / "truncated")
    trail.path.write_text(trail.path.read_text().splitlines()[0] + "\n")
    with pytest.raises(ValueError, match="head mismatch"):
        trail.verify()


def test_export_formats_honor_filters(tmp_path: Path) -> None:
    trail = trail_with(tmp_path)

    markdown = trail.to_markdown(model_version="gpt-4o@2026-02")
    assert "# Model and evaluation audit trail" in markdown
    assert "provider outage" in markdown
    assert "guardrail suite" not in markdown

    csv_path = tmp_path / "trail.csv"
    trail.to_csv(csv_path, dimension="Functional")
    rows = list(csv.DictReader(csv_path.open()))
    assert len(rows) == 1
    assert rows[0]["kind"] == "model_change"
    assert rows[0]["artifact"] == "deployment.yaml"

    data = json.loads(trail.to_json(start="2026-11-02"))
    assert [row["kind"] for row in data] == ["evaluation", "incident"]


def test_invalid_kind_and_empty_summary_are_rejected(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "trail.jsonl")

    with pytest.raises(ValueError, match="unknown trail kind"):
        trail.record(kind="other", summary="x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="summary"):
        trail.record(kind="incident", summary="  ")

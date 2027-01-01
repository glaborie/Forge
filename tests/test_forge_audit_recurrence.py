from __future__ import annotations

import json
from pathlib import Path

import pytest

from forge_audit import AuditTrail, incident_recurrence


def test_incident_must_be_tagged_and_fixed_incident_needs_test(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "trail.jsonl")
    with pytest.raises(ValueError, match="failure_mode"):
        trail.record_incident(failure_mode="  ", summary="blank tag")
    with pytest.raises(ValueError, match="regression_test"):
        trail.record_incident(failure_mode="hallucination", summary="fixed", fixed=True)
    with pytest.raises(ValueError, match="incidents only"):
        trail.record(kind="evaluation", summary="x", failure_mode="hallucination")
    entry = trail.record_incident(failure_mode="hallucination", summary="tagged")
    assert entry.failure_mode == "hallucination"
    assert entry.fixed is False
    trail.verify()


def test_fixed_incident_links_its_regression_test(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "trail.jsonl")
    entry = trail.record_incident(
        failure_mode="prompt_injection",
        summary="guard missed a paraphrase",
        regression_test="tests/test_guard.py::test_paraphrase",
        timestamp="2026-11-03T10:00:00+00:00",
    )
    assert entry.fixed is True
    report = trail.recurrence()
    assert report.regression_tests() == {
        "prompt_injection": ("tests/test_guard.py::test_paraphrase",)
    }
    assert "test_paraphrase" in report.to_markdown()
    trail.verify()


def test_monthly_recurrence_is_by_failure_mode_across_months(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "trail.jsonl")
    trail.record_incident(
        failure_mode="hallucination", summary="jan", timestamp="2026-01-10T00:00:00+00:00"
    )
    trail.record_incident(
        failure_mode="hallucination", summary="feb repeat", timestamp="2026-02-05T00:00:00+00:00"
    )
    trail.record_incident(
        failure_mode="prompt_injection",
        summary="feb new",
        timestamp="2026-02-20T00:00:00+00:00",
    )
    trail.record_incident(
        failure_mode="hallucination", summary="mar repeat", timestamp="2026-03-01T00:00:00+00:00"
    )
    trail.record_incident(
        failure_mode="prompt_injection",
        summary="mar repeat",
        timestamp="2026-03-02T00:00:00+00:00",
    )
    trail.record_incident(
        failure_mode="pii_leak", summary="mar new", timestamp="2026-03-03T00:00:00+00:00"
    )

    report = incident_recurrence(trail.entries())
    assert [month.month for month in report.monthly] == ["2026-01", "2026-02", "2026-03"]
    assert [month.incidents for month in report.monthly] == [1, 2, 3]
    assert [month.recurrent for month in report.monthly] == [0, 1, 2]
    assert [round(month.recurrence_rate, 4) for month in report.monthly] == [0.0, 0.5, 0.6667]
    assert report.monthly[1].failure_modes == {"hallucination": 1, "prompt_injection": 1}
    assert report.failure_modes() == {
        "hallucination": 3,
        "pii_leak": 1,
        "prompt_injection": 2,
    }
    assert report.overall_rate == pytest.approx(0.5)
    data = json.loads(report.to_json())
    assert data["monthly"][1]["recurrence_rate"] == 0.5
    assert "2026-02" in report.to_markdown()


def test_filter_by_failure_mode(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "trail.jsonl")
    trail.record_incident(
        failure_mode="hallucination", summary="a", timestamp="2026-01-01T00:00:00+00:00"
    )
    trail.record_incident(
        failure_mode="prompt_injection", summary="b", timestamp="2026-02-01T00:00:00+00:00"
    )

    report = trail.recurrence(failure_mode="hallucination")

    assert report.total_incidents == 1
    assert list(report.failure_modes()) == ["hallucination"]


def test_legacy_trail_lines_without_incident_fields_still_verify(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "trail.jsonl")
    trail.record(kind="incident", summary="provider outage")
    line = json.loads(trail.path.read_text().splitlines()[0])
    legacy = {
        key: value
        for key, value in line.items()
        if key not in ("failure_mode", "regression_test", "fixed")
    }
    trail.path.write_text(json.dumps(legacy, sort_keys=True) + "\n")
    trail.verify()

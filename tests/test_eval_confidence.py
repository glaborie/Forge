from __future__ import annotations

import json
from pathlib import Path

from forge_eval import gate
from forge_eval.__main__ import main


def run_with(value: float, n: int) -> gate.RecordedRun:
    from forge_eval import RUBRICS, evaluator_version

    version = evaluator_version(RUBRICS["hallucination"], "judge")
    score = gate.Score(
        metric="hallucination",
        value=value,
        reason="",
        trace_id="",
        version=version,
        mode="reference-free",
        at="2026-01-01T00:00:00+00:00",
    )
    cases = [gate.RecordedCase(id=f"c{i}", input="q", output="a", scores=[score]) for i in range(n)]
    return gate.RecordedRun(
        dataset="golden",
        dataset_hash="abc",
        judge="judge",
        at="2026-01-01",
        cases=cases,
        judge_model="judge",
        rubrics={"hallucination": version},
    )


def test_wilson_interval_is_bounded_and_contains_the_mean() -> None:
    values = [0.9] * 10
    low, high = gate.wilson_interval(values)

    assert 0.0 <= low < 0.9 < high <= 1.0
    assert gate.wilson_interval([]) == (0.0, 0.0)
    low_one, high_one = gate.wilson_interval([1.0])
    assert low_one < 1.0 and high_one == 1.0


def test_report_carries_sample_size_interval_and_accuracy_distinction() -> None:
    report = gate.summarize(run_with(0.8, 5), {"hallucination": 0.7}, dataset_hash="abc")
    metric = report.metrics[0]
    data = report.to_dict()

    assert metric.sample_size == 5
    assert 0.0 <= metric.ci_low < metric.mean < metric.ci_high <= 1.0
    assert metric.ci_level == 0.95
    assert metric.benchmark_accuracy == metric.mean
    assert metric.generalized_accuracy == (metric.ci_low, metric.ci_high)
    assert data["sample_size"] == 5
    assert data["confidence_level"] == 0.95
    assert data["metrics"][0]["benchmark_accuracy"] == metric.mean
    assert data["metrics"][0]["generalized_accuracy"] == {
        "low": metric.ci_low,
        "high": metric.ci_high,
        "level": 0.95,
    }
    rendered = report.render()
    assert "benchmark" in rendered
    assert "generalized" in rendered
    assert "95% CI" in rendered


def test_report_json_round_trips_confidence(tmp_path: Path) -> None:
    report = gate.summarize(run_with(0.7, 3), {"hallucination": 0.7}, dataset_hash="abc")
    path = tmp_path / "report.json"

    report.save(path)
    loaded = gate.Report.load(path)
    assert loaded.metrics[0].ci_low == report.metrics[0].ci_low
    assert loaded.metrics[0].ci_high == report.metrics[0].ci_high


def test_old_report_without_interval_loads_with_computed_interval(tmp_path: Path) -> None:
    path = tmp_path / "old.json"
    path.write_text(
        json.dumps(
            {
                "dataset": "golden",
                "dataset_hash": "abc",
                "recorded_hash": "abc",
                "judge": "judge",
                "cases": 2,
                "metrics": [
                    {
                        "metric": "hallucination",
                        "mean": 0.5,
                        "samples": 2,
                        "minimum": 0.7,
                        "version": "v",
                    }
                ],
                "stale_rubrics": [],
                "unpinned": False,
            }
        )
    )
    loaded = gate.Report.load(path)
    metric = loaded.metrics[0]
    assert 0.0 <= metric.ci_low < 0.5 < metric.ci_high <= 1.0


def test_pdf_export_contains_the_rendered_report() -> None:
    report = gate.summarize(run_with(1.0, 9), {"hallucination": 0.7}, dataset_hash="abc")
    pdf = report.to_pdf()

    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"hallucination" in pdf
    assert b"95% CI" in pdf


def test_check_cli_writes_json_and_pdf(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    pdf = tmp_path / "report.pdf"

    code = main(
        [
            "check",
            "--run",
            "evaluation/run.json",
            "--dataset",
            "evaluation/golden.json",
            "--thresholds",
            "evaluation/thresholds.json",
            "--report",
            str(report),
            "--pdf",
            str(pdf),
        ]
    )

    assert code == 0
    assert report.exists()
    assert pdf.read_bytes().startswith(b"%PDF-1.4")
    data = json.loads(report.read_text())
    assert data["sample_size"] == 9
    assert all("ci_low" in metric for metric in data["metrics"])

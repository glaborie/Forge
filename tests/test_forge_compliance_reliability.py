from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from forge_compliance import (
    DEFAULT_WEIGHTS,
    ReliabilityDashboard,
    ReliabilityError,
    compute_reliability,
    weighted_geometric_mean,
)
from forge_compliance.__main__ import main


def components(
    functional: dict[str, float] | None = None,
    security: dict[str, float] | None = None,
    operational: dict[str, float] | None = None,
    temporal: dict[str, float] | None = None,
) -> dict[str, dict[str, float]]:
    return {
        "Functional": functional or {"hallucination": 95.0, "faithfulness": 90.0},
        "Security": security or {"owasp_covered": 80.0},
        "Operational": operational or {"latency_slo": 70.0},
        "Temporal": temporal or {"recurrence": 60.0},
    }


def test_default_weights_match_matrix_and_composite_is_geometric() -> None:
    assert DEFAULT_WEIGHTS == {
        "Functional": 0.35,
        "Security": 0.30,
        "Operational": 0.15,
        "Temporal": 0.20,
    }
    snapshot = compute_reliability(components(), timestamp="2027-01-01T00:00:00+00:00")

    assert snapshot.dimensions["Functional"].score == 92.5
    expected = math.exp(
        0.35 * math.log(92.5) + 0.30 * math.log(80) + 0.15 * math.log(70) + 0.20 * math.log(60)
    )
    assert snapshot.score == pytest.approx(expected)
    assert snapshot.dimensions["Functional"].components == {
        "hallucination": 95.0,
        "faithfulness": 90.0,
    }


def test_zero_in_one_dimension_collapses_the_composite() -> None:
    snapshot = compute_reliability(components(temporal={"recurrence": 0.0}))
    assert snapshot.score == 0.0


def test_custom_weights_are_normalised() -> None:
    scores = {"Functional": 100.0, "Security": 50.0, "Operational": 50.0, "Temporal": 50.0}
    equal = weighted_geometric_mean(
        scores, {"Functional": 1, "Security": 1, "Operational": 1, "Temporal": 1}
    )
    assert equal == pytest.approx((100 * 50 * 50 * 50) ** (1 / 4))


@pytest.mark.parametrize(
    "bad_components, match",
    [
        ({"Functional": {"x": 50}}, "exactly Functional"),
        (
            {**components(), "Extra": {"x": 50}},
            "exactly Functional",
        ),
        ({**components(), "Security": {}}, "at least one component"),
        (components(security={"x": 101}), "between 0 and 100"),
        (components(security={"x": float("nan")}), "between 0 and 100"),
    ],
)
def test_invalid_components_are_rejected(
    bad_components: dict[str, dict[str, float]], match: str
) -> None:
    with pytest.raises(ReliabilityError, match=match):
        compute_reliability(bad_components)


def test_invalid_weights_are_rejected() -> None:
    with pytest.raises(ReliabilityError, match="cover all four"):
        weighted_geometric_mean(
            {"Functional": 100, "Security": 100, "Operational": 100, "Temporal": 100},
            {"Functional": 1, "Security": 1, "Operational": 1},
        )
    with pytest.raises(ReliabilityError, match="non-negative"):
        weighted_geometric_mean(
            {"Functional": 100, "Security": 100, "Operational": 100, "Temporal": 100},
            {"Functional": -1, "Security": 1, "Operational": 1, "Temporal": 1},
        )
    with pytest.raises(ReliabilityError, match="positive sum"):
        weighted_geometric_mean(
            {"Functional": 100, "Security": 100, "Operational": 100, "Temporal": 100},
            {"Functional": 0, "Security": 0, "Operational": 0, "Temporal": 0},
        )


def test_dashboard_history_drilldown_and_trend(tmp_path: Path) -> None:
    path = tmp_path / "history.jsonl"
    dashboard = ReliabilityDashboard(path)
    first = dashboard.record(
        components(functional={"hallucination": 80.0, "faithfulness": 80.0}),
        timestamp="2026-12-01T00:00:00+00:00",
    )
    second = dashboard.record(
        components(functional={"hallucination": 95.0, "faithfulness": 90.0}),
        timestamp="2027-01-01T00:00:00+00:00",
    )
    assert len(path.read_text().splitlines()) == 2

    reopened = ReliabilityDashboard(path)
    assert [s.timestamp for s in reopened.snapshots()] == [
        "2026-12-01T00:00:00+00:00",
        "2027-01-01T00:00:00+00:00",
    ]
    assert reopened.latest() == second
    assert reopened.trend() == [
        ("2026-12-01T00:00:00+00:00", first.score),
        ("2027-01-01T00:00:00+00:00", second.score),
    ]
    assert reopened.trend("Functional") == [
        ("2026-12-01T00:00:00+00:00", 80.0),
        ("2027-01-01T00:00:00+00:00", 92.5),
    ]
    assert reopened.trend("Functional", "hallucination") == [
        ("2026-12-01T00:00:00+00:00", 80.0),
        ("2027-01-01T00:00:00+00:00", 95.0),
    ]
    assert reopened.trend("Functional", "context_recall") == [
        ("2026-12-01T00:00:00+00:00", None),
        ("2027-01-01T00:00:00+00:00", None),
    ]
    with pytest.raises(ReliabilityError, match="component trend"):
        reopened.trend(component="hallucination")
    with pytest.raises(ReliabilityError, match="unknown dimension"):
        reopened.trend("Reliability")

    markdown = reopened.to_markdown()
    assert "Latest score" in markdown
    assert "hallucination" in markdown
    assert "2026-12-01T00:00:00+00:00" in markdown
    data = json.loads(reopened.to_json())
    assert data["latest"]["dimensions"]["Functional"]["components"]["faithfulness"] == 90.0
    assert len(data["trend"]) == 2


def test_html_dashboard_escapes_component_names_and_shows_drilldown() -> None:
    dashboard = ReliabilityDashboard()
    dashboard.record(
        components(security={"<script>x</script>": 50.0, "owasp_coverage": 80.0}),
        timestamp="2027-01-01T00:00:00+00:00",
    )
    document = dashboard.to_html()
    assert "<!doctype html>" in document
    assert "Reliability score dashboard" in document
    assert "&lt;script&gt;x&lt;/script&gt;" in document
    assert "owasp_coverage" in document


def test_cli_renders_history_and_writes_html(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    history = tmp_path / "history.jsonl"
    ReliabilityDashboard(history).record(components(), timestamp="2027-01-01T00:00:00+00:00")
    html_path = tmp_path / "dashboard.html"

    code = main(["--reliability", "--history", str(history), "--html", str(html_path)])

    assert code == 0
    assert "Reliability score dashboard" in capsys.readouterr().out
    assert html_path.exists()
    assert "Reliability score dashboard" in html_path.read_text()
    assert main(["--reliability", "--history", str(tmp_path / "missing.jsonl")]) == 1
    assert main(["--reliability"]) == 1

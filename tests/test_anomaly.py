from __future__ import annotations

import pytest

from forge_drift import AnomalyDetector, AnomalyError, ObservedRequest, percentile


def request(
    trace_id: str, endpoint: str, latency_ms: float, error: bool = False
) -> ObservedRequest:
    return ObservedRequest(trace_id, endpoint, latency_ms, error)


def baseline() -> list[ObservedRequest]:
    return [request(f"b{i}", "/chat", 100.0 + i, error=(i == 0)) for i in range(10)] + [
        request(f"h{i}", "/health", 10.0) for i in range(10)
    ]


def test_baseline_is_learned_per_endpoint() -> None:
    detector = AnomalyDetector(min_baseline=10).fit(baseline())

    chat = detector.baseline("/chat")
    health = detector.baseline("/health")
    assert chat is not None and health is not None
    assert chat.samples == 10
    assert chat.error_rate == 0.1
    assert chat.p95_ms == pytest.approx(108.55)
    assert health.error_rate == 0.0
    assert health.p95_ms == pytest.approx(10.0)
    assert set(detector.baselines) == {"/chat", "/health"}


def test_latency_deviation_alerts_with_trace_links() -> None:
    seen = []
    detector = AnomalyDetector(min_baseline=10, latency_factor=1.5, alert=seen.append).fit(
        baseline()
    )
    current = [request("ok1", "/chat", 110.0), request("slow1", "/chat", 200.0)]

    alerts = detector.check(current)

    assert [alert.kind for alert in alerts] == ["latency"]
    alert = alerts[0]
    assert alert.endpoint == "/chat"
    assert alert.observed == pytest.approx(195.5)
    assert alert.threshold == pytest.approx(108.55 * 1.5, abs=0.01)
    assert alert.trace_ids == ("slow1",)
    assert seen == alerts


def test_error_rate_deviation_alerts_with_links() -> None:
    detector = AnomalyDetector(min_baseline=10, error_rate_delta=0.05).fit(baseline())
    current = [
        request("e1", "/chat", 100.0, error=True),
        request("e2", "/chat", 100.0, error=True),
        request("ok", "/chat", 100.0),
    ]

    alerts = detector.check(current)

    error_alerts = [alert for alert in alerts if alert.kind == "error_rate"]
    assert len(error_alerts) == 1
    assert error_alerts[0].observed == pytest.approx(0.6667)
    assert error_alerts[0].threshold == pytest.approx(0.15)
    assert error_alerts[0].trace_ids == ("e1", "e2")


def test_healthy_traffic_does_not_alert() -> None:
    detector = AnomalyDetector(min_baseline=10).fit(baseline())

    assert detector.check([request("ok", "/chat", 105.0), request("ok2", "/chat", 100.0)]) == []
    assert detector.check([]) == []
    assert detector.check([request("new", "/unknown", 999.0)]) == []


def test_validation_errors() -> None:
    with pytest.raises(AnomalyError):
        AnomalyDetector(min_baseline=0)
    with pytest.raises(AnomalyError):
        AnomalyDetector(latency_factor=0.5)
    with pytest.raises(AnomalyError):
        AnomalyDetector(error_rate_delta=1.5)
    with pytest.raises(AnomalyError):
        AnomalyDetector().fit([])
    with pytest.raises(AnomalyError):
        AnomalyDetector(min_baseline=10).fit([request("a", "/chat", 1.0)])

    detector = AnomalyDetector(min_baseline=2)
    with pytest.raises(AnomalyError):
        detector.check([request("a", "/chat", 1.0)])
    with pytest.raises(AnomalyError):
        AnomalyDetector(min_baseline=2).fit([request("a", "/chat", float("nan"))])
    with pytest.raises(AnomalyError):
        percentile([], 95)

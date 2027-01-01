from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from forge_audit import AuditTrail
from forge_rollout import (
    Breach,
    CanaryPolicy,
    CanaryRollout,
    Evaluation,
    RolloutError,
    Threshold,
)

HEALTHY = {
    "functional": {"hallucination": 0.9, "answer_rate": 0.98},
    "security": {"injection_rate": 0.0},
    "operational": {"error_rate": 0.01, "p95_ms": 800.0},
}


def policy(percentage: float = 5.0) -> CanaryPolicy:
    return CanaryPolicy(
        canary_percentage=percentage,
        functional={
            "hallucination": Threshold(minimum=0.7),
            "answer_rate": Threshold(minimum=0.9),
        },
        security={"injection_rate": Threshold(maximum=0.0)},
        operational={"error_rate": Threshold(maximum=0.05), "p95_ms": Threshold(maximum=1500)},
    )


def rollout(tmp_path: Path, **kwargs: object) -> CanaryRollout:
    return CanaryRollout(
        stable="model-v1",
        candidate="model-v2",
        policy=policy(),
        audit=AuditTrail(tmp_path / "trail.jsonl"),
        clock=lambda: datetime(2027, 1, 1, tzinfo=UTC),
        **kwargs,
    )


def test_canary_percentage_is_configurable_and_deterministic(tmp_path: Path) -> None:
    small = rollout(tmp_path)
    units = [f"user-{index}" for index in range(10_000)]
    routed = [small.route(unit) for unit in units]

    share = routed.count("model-v2") / len(routed)
    assert 0.04 <= share <= 0.06
    assert small.route("user-123") == small.route("user-123")
    assert all(version in {"model-v1", "model-v2"} for version in routed)

    full = CanaryRollout(
        stable="model-v1",
        candidate="model-v2",
        policy=policy(100),
        audit=AuditTrail(tmp_path / "full.jsonl"),
    )
    assert {full.route(unit) for unit in units} == {"model-v2"}

    none = CanaryRollout(
        stable="model-v1",
        candidate="model-v2",
        policy=policy(0),
        audit=AuditTrail(tmp_path / "none.jsonl"),
    )
    assert {none.route(unit) for unit in units} == {"model-v1"}


def test_invalid_percentage_and_empty_policy_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(RolloutError, match="between 0 and 100"):
        policy(-1)
    with pytest.raises(RolloutError, match="between 0 and 100"):
        policy(101)
    with pytest.raises(RolloutError, match="at least one threshold"):
        CanaryPolicy(canary_percentage=5)


def test_a_threshold_needs_a_bound_and_valid_range() -> None:
    with pytest.raises(RolloutError, match="minimum, a maximum"):
        Threshold()
    with pytest.raises(RolloutError, match="cannot exceed"):
        Threshold(minimum=0.9, maximum=0.1)


def test_healthy_metrics_keep_the_canary_running_and_unrolled_back(tmp_path: Path) -> None:
    canary = rollout(tmp_path)

    result = canary.evaluate(HEALTHY)

    assert isinstance(result, Evaluation)
    assert result.passed
    assert not result.rolled_back
    assert not canary.rolled_back
    assert canary.audit.entries() == []


@pytest.mark.parametrize(
    ("dimension", "metric", "value"),
    [
        ("functional", "hallucination", 0.4),
        ("security", "injection_rate", 0.1),
        ("operational", "p95_ms", 4000.0),
    ],
)
def test_a_breach_in_any_dimension_triggers_rollback_and_audit(
    tmp_path: Path, dimension: str, metric: str, value: float
) -> None:
    canary = rollout(tmp_path)
    metrics = {key: dict(values) for key, values in HEALTHY.items()}
    metrics[dimension][metric] = value

    result = canary.evaluate(metrics)

    assert not result.passed
    assert result.rolled_back
    assert canary.rolled_back
    assert len(result.breaches) == 1
    breach = result.breaches[0]
    assert isinstance(breach, Breach)
    assert (breach.dimension, breach.metric, breach.value) == (dimension, metric, value)
    assert all(canary.route(f"user-{i}") == "model-v1" for i in range(100))
    entries = canary.audit.entries()
    assert len(entries) == 1
    assert entries[0].kind == "incident"
    assert entries[0].dimension == dimension
    assert entries[0].artifact == "model-v2"
    assert entries[0].model_version == "model-v1"
    assert "rollback model-v2 -> model-v1" in entries[0].summary
    assert metric in entries[0].summary
    canary.audit.verify()


def test_a_missing_or_non_finite_metric_is_a_breach(tmp_path: Path) -> None:
    canary = rollout(tmp_path)
    metrics = {key: dict(values) for key, values in HEALTHY.items()}
    del metrics["security"]["injection_rate"]

    result = canary.evaluate(metrics)

    assert volume_breach(result, "security", "injection_rate") is not None
    assert canary.rolled_back

    other = rollout(tmp_path / "other")
    nan_metrics = {key: dict(values) for key, values in HEALTHY.items()}
    nan_metrics["operational"]["error_rate"] = float("nan")
    assert not other.evaluate(nan_metrics).passed


def volume_breach(result: Evaluation, dimension: str, metric: str) -> Breach | None:
    return next(
        (
            breach
            for breach in result.breaches
            if (breach.dimension, breach.metric) == (dimension, metric)
        ),
        None,
    )


def test_repeated_evaluation_after_rollback_audits_once(tmp_path: Path) -> None:
    canary = rollout(tmp_path)
    broken = {key: dict(values) for key, values in HEALTHY.items()}
    broken["security"]["injection_rate"] = 0.2

    canary.evaluate(broken)
    canary.evaluate(broken)

    assert len(canary.audit.entries()) == 1


def test_promote_routes_every_unit_to_the_candidate_and_audits(tmp_path: Path) -> None:
    canary = rollout(tmp_path)

    canary.promote()
    assert canary.promoted
    assert {canary.route(f"user-{index}") for index in range(50)} == {"model-v2"}
    entries = canary.audit.entries()
    assert len(entries) == 1
    assert entries[0].kind == "model_change"
    assert entries[0].model_version == "model-v2"
    canary.audit.verify()


def test_cannot_promote_after_rollback_or_route_empty_unit(tmp_path: Path) -> None:
    canary = rollout(tmp_path)
    broken = {key: dict(values) for key, values in HEALTHY.items()}
    broken["functional"]["hallucination"] = 0.1
    canary.evaluate(broken)

    with pytest.raises(RolloutError, match="rolled-back"):
        canary.promote()
    with pytest.raises(RolloutError, match="unit_id"):
        canary.route("")


def test_stable_and_candidate_must_differ(tmp_path: Path) -> None:
    with pytest.raises(RolloutError, match="must differ"):
        CanaryRollout(
            stable="v1",
            candidate="v1",
            policy=policy(),
            audit=AuditTrail(tmp_path / "trail.jsonl"),
        )

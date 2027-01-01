from __future__ import annotations

import pytest

from forge_resilience import BudgetAlert, BudgetLimit, BudgetLimiter, Usage


def test_soft_and_hard_alerts_fire_once_each() -> None:
    sent: list[BudgetAlert] = []
    limiter = BudgetLimiter(
        {"tenant:acme": BudgetLimit(max_tokens=100)},
        on_alert=sent.append,
    )

    assert limiter.record("acme", "chat", tokens=79) == []
    soft = limiter.record("acme", "chat", tokens=1)
    assert [alert.level for alert in soft] == ["soft"]
    assert soft[0].limit == 80
    assert soft[0].ratio == 1.0

    assert limiter.record("acme", "chat", tokens=19) == []
    hard = limiter.record("acme", "chat", tokens=1)
    assert [alert.level for alert in hard] == ["hard"]
    assert hard[0].limit == 100
    assert limiter.record("acme", "chat", tokens=5) == []
    assert [alert.level for alert in sent] == ["soft", "hard"]


def test_a_jump_to_the_hard_limit_emits_both_levels() -> None:
    limiter = BudgetLimiter({"workload:batch": BudgetLimit(max_cost=10.0)})

    alerts = limiter.record("acme", "batch", cost=10.0)

    assert [alert.level for alert in alerts] == ["soft", "hard"]
    assert alerts[0].limit == 8.0
    assert alerts[1].limit == 10.0


def test_soft_and_hard_cost_limits_can_be_explicit() -> None:
    limiter = BudgetLimiter({"tenant:acme": BudgetLimit(max_cost=10.0, soft_cost=3.0)})

    soft = limiter.record("acme", "chat", cost=3.0)
    assert [alert.level for alert in soft] == ["soft"]
    hard = limiter.record("acme", "chat", cost=7.0)
    assert [alert.level for alert in hard] == ["hard"]


def test_hard_limit_blocks_or_throttles_the_next_request() -> None:
    limiter = BudgetLimiter({"tenant:acme": BudgetLimit(max_tokens=10)})
    assert limiter.check("acme", "chat").allowed is True

    limiter.record("acme", "chat", tokens=10)
    decision = limiter.check("acme", "chat")
    assert decision.allowed is False
    assert decision.action == "block"
    assert "hard budget exceeded" in decision.reason

    throttled = BudgetLimiter({"tenant:acme": BudgetLimit(max_cost=1.0)}, mode="throttle")
    throttled.record("acme", "chat", cost=1.0)
    assert throttled.check("acme", "chat").action == "throttle"


def test_tenant_and_workload_limits_are_independent() -> None:
    limiter = BudgetLimiter(
        {
            "tenant:acme": BudgetLimit(max_tokens=100),
            "workload:batch": BudgetLimit(max_cost=1.0),
        }
    )
    limiter.record("acme", "chat", tokens=50, cost=2.0)
    assert limiter.check("acme", "chat").allowed is True
    limiter.record("other", "batch", cost=1.0)
    assert limiter.check("other", "batch").allowed is False
    assert limiter.check("other", "chat").allowed is True
    assert limiter.check("acme", "chat").allowed is True

    assert limiter.record("acme", "chat", tokens=30) == [
        BudgetAlert("acme", "chat", "tenant:acme", "tokens", "soft", 80.0, 80.0, 1.0)
    ]


def test_spend_by_tenant_aggregates_workloads() -> None:
    limiter = BudgetLimiter({})
    limiter.record("acme", "chat", tokens=10, cost=0.1)
    limiter.record("acme", "batch", tokens=5, cost=0.2)
    limiter.record("other", "chat", tokens=3, cost=0.3)

    assert limiter.usage("acme", "chat") == Usage(tokens=10, cost=0.1)
    assert limiter.spend_by_tenant() == {
        "acme": {"tokens": 15.0, "cost": pytest.approx(0.3)},
        "other": {"tokens": 3.0, "cost": pytest.approx(0.3)},
    }


def test_limits_validate_and_negative_usage_is_rejected() -> None:
    with pytest.raises(ValueError):
        BudgetLimit(max_tokens=-1)
    with pytest.raises(ValueError):
        BudgetLimit(max_tokens=10, soft_tokens=11)
    with pytest.raises(ValueError):
        BudgetLimit(soft_ratio=0)
    with pytest.raises(ValueError):
        BudgetLimiter({}, mode="warn")

    limiter = BudgetLimiter({})
    with pytest.raises(ValueError):
        limiter.record("acme", "chat", tokens=-1)

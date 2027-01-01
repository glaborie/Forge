"""Per-tenant and per-workload token/cost budgets.

Limits are keyed `tenant:<id>` or `workload:<name>`. Usage crossing the soft
threshold (default 80% of hard) raises an alert, crossing hard raises another;
`check()` then blocks or throttles the next request according to `mode`.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(frozen=True)
class BudgetLimit:
    max_tokens: int | None = None
    max_cost: float | None = None
    soft_tokens: int | None = None
    soft_cost: float | None = None
    soft_ratio: float = 0.8

    def __post_init__(self) -> None:
        if not 0 < self.soft_ratio <= 1:
            raise ValueError("soft_ratio must be in (0, 1]")
        for name in ("max_tokens", "soft_tokens"):
            value = getattr(self, name)
            if value is not None and value < 0:
                raise ValueError(f"{name} must be non-negative")
        for name in ("max_cost", "soft_cost"):
            value = getattr(self, name)
            if value is not None and value < 0:
                raise ValueError(f"{name} must be non-negative")
        if (
            self.soft_tokens is not None
            and self.max_tokens is not None
            and self.soft_tokens > self.max_tokens
        ):
            raise ValueError("soft_tokens cannot exceed max_tokens")
        if (
            self.soft_cost is not None
            and self.max_cost is not None
            and self.soft_cost > self.max_cost
        ):
            raise ValueError("soft_cost cannot exceed max_cost")

    def token_thresholds(self) -> tuple[int | None, int | None]:
        soft = self.soft_tokens
        if soft is None and self.max_tokens is not None:
            soft = math.ceil(self.max_tokens * self.soft_ratio)
        return soft, self.max_tokens

    def cost_thresholds(self) -> tuple[float | None, float | None]:
        soft = self.soft_cost
        if soft is None and self.max_cost is not None:
            soft = self.max_cost * self.soft_ratio
        return soft, self.max_cost


@dataclass
class Usage:
    tokens: int = 0
    cost: float = 0.0


@dataclass(frozen=True)
class BudgetAlert:
    tenant: str
    workload: str
    scope: str
    metric: str
    level: str
    used: float
    limit: float
    ratio: float


@dataclass(frozen=True)
class BudgetDecision:
    allowed: bool
    action: str
    reason: str = ""
    alerts: tuple[BudgetAlert, ...] = ()


@dataclass
class BudgetLimiter:
    limits: dict[str, BudgetLimit]
    on_alert: Callable[[BudgetAlert], None] | None = None
    mode: str = "block"
    _usage: dict[tuple[str, str], Usage] = field(default_factory=dict, init=False)
    _alerted: set[tuple[str, str, str, str]] = field(default_factory=set, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self) -> None:
        if self.mode not in ("block", "throttle"):
            raise ValueError("mode must be 'block' or 'throttle'")

    def _matching(self, tenant: str, workload: str) -> list[tuple[str, BudgetLimit]]:
        keys = (f"tenant:{tenant}", f"workload:{workload}")
        return [(key, self.limits[key]) for key in keys if key in self.limits]

    def _hard_breach(self, tenant: str, workload: str, usage: Usage) -> str | None:
        for scope, limit in self._matching(tenant, workload):
            _, hard_tokens = limit.token_thresholds()
            if hard_tokens is not None and usage.tokens >= hard_tokens:
                return f"{scope} tokens {usage.tokens}/{hard_tokens}"
            _, hard_cost = limit.cost_thresholds()
            if hard_cost is not None and usage.cost >= hard_cost:
                return f"{scope} cost {usage.cost:.4f}/{hard_cost:.4f}"
        return None

    def check(self, tenant: str, workload: str) -> BudgetDecision:
        with self._lock:
            usage = self._usage.get((tenant, workload), Usage())
            breach = self._hard_breach(tenant, workload, usage)
        if breach is None:
            return BudgetDecision(allowed=True, action="allow")
        return BudgetDecision(
            allowed=False,
            action=self.mode,
            reason=f"hard budget exceeded: {breach}",
        )

    def record(
        self, tenant: str, workload: str, *, tokens: int = 0, cost: float = 0.0
    ) -> list[BudgetAlert]:
        if tokens < 0 or cost < 0:
            raise ValueError("tokens and cost must be non-negative")
        alerts: list[BudgetAlert] = []
        with self._lock:
            usage = self._usage.setdefault((tenant, workload), Usage())
            usage.tokens += tokens
            usage.cost += cost
            for scope, limit in self._matching(tenant, workload):
                soft_tokens, hard_tokens = limit.token_thresholds()
                alerts.extend(
                    self._alerts_for(
                        tenant,
                        workload,
                        scope,
                        "tokens",
                        usage.tokens,
                        soft_tokens,
                        hard_tokens,
                    )
                )
                soft_cost, hard_cost = limit.cost_thresholds()
                alerts.extend(
                    self._alerts_for(
                        tenant,
                        workload,
                        scope,
                        "cost",
                        usage.cost,
                        soft_cost,
                        hard_cost,
                    )
                )
        if self.on_alert is not None:
            for alert in alerts:
                self.on_alert(alert)
        return alerts

    def _alerts_for(
        self,
        tenant: str,
        workload: str,
        scope: str,
        metric: str,
        used: float,
        soft: float | None,
        hard: float | None,
    ) -> list[BudgetAlert]:
        out: list[BudgetAlert] = []
        for level, threshold in (("soft", soft), ("hard", hard)):
            if threshold is None or used < threshold:
                continue
            key = (tenant, workload, f"{scope}:{metric}", level)
            if key in self._alerted:
                continue
            self._alerted.add(key)
            out.append(
                BudgetAlert(
                    tenant=tenant,
                    workload=workload,
                    scope=scope,
                    metric=metric,
                    level=level,
                    used=float(used),
                    limit=float(threshold),
                    ratio=float(used / threshold) if threshold else 0.0,
                )
            )
        return out

    def usage(self, tenant: str, workload: str) -> Usage:
        with self._lock:
            usage = self._usage.get((tenant, workload), Usage())
            return Usage(tokens=usage.tokens, cost=usage.cost)

    def spend_by_tenant(self) -> dict[str, dict[str, float]]:
        totals: dict[str, dict[str, float]] = {}
        with self._lock:
            for (tenant, _workload), usage in self._usage.items():
                bucket = totals.setdefault(tenant, {"tokens": 0.0, "cost": 0.0})
                bucket["tokens"] += usage.tokens
                bucket["cost"] += usage.cost
        return totals

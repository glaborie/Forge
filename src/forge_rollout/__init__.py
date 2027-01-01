"""Canary deployment routing with automatic rollback on reliability breaches.

A configurable percentage of traffic is routed to the candidate model; observed
functional, security and operational metrics are checked against explicit
thresholds. Any breach (including a missing metric, because silence is not a
pass) rolls the rollout back to the stable model and records an incident in the
audit trail. This package decides routing and rollback state; the gateway applies
the returned version and the deployment system performs the actual swap.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

from forge_audit import AuditTrail

DIMENSIONS = ("functional", "security", "operational")


class RolloutError(ValueError):
    """The canary policy or state is invalid."""


@dataclass(frozen=True)
class Threshold:
    minimum: float | None = None
    maximum: float | None = None

    def __post_init__(self) -> None:
        if self.minimum is None and self.maximum is None:
            raise RolloutError("a threshold needs a minimum, a maximum, or both")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise RolloutError("threshold minimum cannot exceed maximum")

    def breached(self, value: float) -> bool:
        return (self.minimum is not None and value < self.minimum) or (
            self.maximum is not None and value > self.maximum
        )


@dataclass(frozen=True)
class CanaryPolicy:
    canary_percentage: float
    functional: Mapping[str, Threshold] = field(default_factory=dict)
    security: Mapping[str, Threshold] = field(default_factory=dict)
    operational: Mapping[str, Threshold] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.canary_percentage <= 100.0:
            raise RolloutError("canary_percentage must be between 0 and 100")
        if not (self.functional or self.security or self.operational):
            raise RolloutError("at least one threshold is required")

    def rules(self) -> list[tuple[str, str, Threshold]]:
        rules: list[tuple[str, str, Threshold]] = []
        for dimension in DIMENSIONS:
            for metric, threshold in getattr(self, dimension).items():
                rules.append((dimension, str(metric), threshold))
        return rules


@dataclass(frozen=True)
class Breach:
    dimension: str
    metric: str
    value: float | None
    threshold: Threshold

    @property
    def reason(self) -> str:
        if self.value is None:
            return f"{self.dimension}.{self.metric} was not observed"
        bounds = []
        if self.threshold.minimum is not None:
            bounds.append(f"minimum {self.threshold.minimum:g}")
        if self.threshold.maximum is not None:
            bounds.append(f"maximum {self.threshold.maximum:g}")
        return f"{self.dimension}.{self.metric}={self.value:g} breached {' / '.join(bounds)}"


@dataclass(frozen=True)
class Evaluation:
    breaches: tuple[Breach, ...]
    rolled_back: bool

    @property
    def passed(self) -> bool:
        return not self.breaches


class CanaryRollout:
    """Route traffic to a candidate and roll back on a reliability threshold breach."""

    def __init__(
        self,
        *,
        stable: str,
        candidate: str,
        policy: CanaryPolicy,
        audit: AuditTrail,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not stable.strip() or not candidate.strip():
            raise RolloutError("stable and candidate model versions must be named")
        if stable == candidate:
            raise RolloutError("stable and candidate must differ")
        self.stable = stable
        self.candidate = candidate
        self.policy = policy
        self.audit = audit
        self.clock = clock or (lambda: datetime.now(UTC))
        self.rolled_back = False
        self.promoted = False
        self.breaches: tuple[Breach, ...] = ()

    def route(self, unit_id: str) -> str:
        """Return the model version for a unit; deterministic per unit and candidate."""
        if not unit_id:
            raise RolloutError("unit_id must not be empty")
        if self.rolled_back:
            return self.stable
        if self.promoted:
            return self.candidate
        digest = hashlib.sha256(f"{unit_id}:{self.candidate}".encode()).digest()
        bucket = int.from_bytes(digest[:4], "big") % 10000
        if bucket < self.policy.canary_percentage * 100:
            return self.candidate
        return self.stable

    def evaluate(self, metrics: Mapping[str, Mapping[str, float]]) -> Evaluation:
        """Check observed metrics; any breach rolls the rollout back and audits it."""
        breaches: list[Breach] = []
        for dimension, metric, threshold in self.policy.rules():
            observed = metrics.get(dimension, {})
            raw = observed.get(metric)
            if raw is None or not math.isfinite(float(raw)):
                breaches.append(Breach(dimension, metric, None, threshold))
                continue
            value = float(raw)
            if threshold.breached(value):
                breaches.append(Breach(dimension, metric, value, threshold))
        if breaches:
            self._rollback(breaches)
        return Evaluation(breaches=tuple(breaches), rolled_back=self.rolled_back)

    def _rollback(self, breaches: list[Breach]) -> None:
        if self.rolled_back:
            return
        self.rolled_back = True
        self.promoted = False
        self.breaches = tuple(breaches)
        dimensions = ", ".join(sorted({breach.dimension for breach in breaches}))
        summary = f"canary rollback {self.candidate} -> {self.stable}: " + "; ".join(
            breach.reason for breach in breaches
        )
        self.audit.record(
            kind="incident",
            summary=summary,
            model_version=self.stable,
            dimension=dimensions,
            artifact=self.candidate,
            timestamp=self.clock().isoformat(timespec="seconds"),
            failure_mode="reliability_breach",
        )

    def promote(self) -> None:
        """Make the candidate the permanent version after a healthy canary."""
        if self.rolled_back:
            raise RolloutError("cannot promote a rolled-back canary")
        if self.promoted:
            return
        self.promoted = True
        self.audit.record(
            kind="model_change",
            summary=f"canary promoted {self.candidate} over {self.stable}",
            model_version=self.candidate,
            dimension="Temporal",
            artifact=self.candidate,
            timestamp=self.clock().isoformat(timespec="seconds"),
        )

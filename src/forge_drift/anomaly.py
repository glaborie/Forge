"""Latency and error-rate anomaly alerts with a per-endpoint baseline.

The baseline is learned per endpoint from observed requests (P95 latency and
error rate). `check()` compares current requests against it and returns alerts
that link back to the offending trace ids.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable
from dataclasses import dataclass


class AnomalyError(ValueError):
    """An anomaly configuration or observation is invalid."""


@dataclass(frozen=True)
class ObservedRequest:
    trace_id: str
    endpoint: str
    latency_ms: float
    error: bool = False


@dataclass(frozen=True)
class EndpointBaseline:
    endpoint: str
    samples: int
    p95_ms: float
    error_rate: float


@dataclass(frozen=True)
class AnomalyAlert:
    endpoint: str
    kind: str
    observed: float
    baseline: float
    threshold: float
    trace_ids: tuple[str, ...]


def percentile(values: Iterable[float], rank: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise AnomalyError("percentile needs at least one value")
    index = (len(ordered) - 1) * rank / 100
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    weight = index - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def _validate(requests: Iterable[ObservedRequest]) -> list[ObservedRequest]:
    out = list(requests)
    for request in out:
        if not request.trace_id or not request.endpoint:
            raise AnomalyError("trace_id and endpoint must be non-empty")
        if not math.isfinite(request.latency_ms) or request.latency_ms < 0:
            raise AnomalyError("latency_ms must be finite and non-negative")
    return out


class AnomalyDetector:
    """Learn endpoint baselines, then alert on P95 latency or error-rate deviation."""

    def __init__(
        self,
        *,
        min_baseline: int = 10,
        latency_factor: float = 1.5,
        error_rate_delta: float = 0.05,
        alert: Callable[[AnomalyAlert], None] | None = None,
    ) -> None:
        if min_baseline < 1:
            raise AnomalyError("min_baseline must be at least 1")
        if latency_factor < 1:
            raise AnomalyError("latency_factor must be at least 1")
        if not 0 <= error_rate_delta <= 1:
            raise AnomalyError("error_rate_delta must be in 0..1")
        self.min_baseline = min_baseline
        self.latency_factor = latency_factor
        self.error_rate_delta = error_rate_delta
        self.alert = alert
        self._baselines: dict[str, EndpointBaseline] = {}

    @property
    def baselines(self) -> dict[str, EndpointBaseline]:
        return dict(self._baselines)

    def baseline(self, endpoint: str) -> EndpointBaseline | None:
        return self._baselines.get(endpoint)

    def fit(self, requests: Iterable[ObservedRequest]) -> AnomalyDetector:
        samples = _validate(requests)
        if not samples:
            raise AnomalyError("baseline needs at least one request")
        grouped: dict[str, list[ObservedRequest]] = {}
        for request in samples:
            grouped.setdefault(request.endpoint, []).append(request)
        baselines: dict[str, EndpointBaseline] = {}
        for endpoint, group in grouped.items():
            if len(group) < self.min_baseline:
                raise AnomalyError(
                    f"baseline for {endpoint!r} has {len(group)} sample(s), "
                    f"needs at least {self.min_baseline}"
                )
            p95 = percentile((request.latency_ms for request in group), 95)
            errors = sum(1 for request in group if request.error)
            baselines[endpoint] = EndpointBaseline(
                endpoint=endpoint,
                samples=len(group),
                p95_ms=p95,
                error_rate=errors / len(group),
            )
        self._baselines = baselines
        return self

    def check(self, requests: Iterable[ObservedRequest]) -> list[AnomalyAlert]:
        if not self._baselines:
            raise AnomalyError("fit a baseline first")
        samples = _validate(requests)
        grouped: dict[str, list[ObservedRequest]] = {}
        for request in samples:
            grouped.setdefault(request.endpoint, []).append(request)
        alerts: list[AnomalyAlert] = []
        for endpoint, group in grouped.items():
            baseline = self._baselines.get(endpoint)
            if baseline is None:
                continue
            p95 = percentile((request.latency_ms for request in group), 95)
            latency_threshold = baseline.p95_ms * self.latency_factor
            if p95 > latency_threshold:
                offenders = [r for r in group if r.latency_ms > latency_threshold]
                if not offenders:
                    offenders = [max(group, key=lambda request: request.latency_ms)]
                alerts.append(
                    AnomalyAlert(
                        endpoint=endpoint,
                        kind="latency",
                        observed=round(p95, 3),
                        baseline=round(baseline.p95_ms, 3),
                        threshold=round(latency_threshold, 3),
                        trace_ids=tuple(request.trace_id for request in offenders),
                    )
                )
            error_rate = sum(1 for request in group if request.error) / len(group)
            error_threshold = baseline.error_rate + self.error_rate_delta
            if error_rate > error_threshold:
                alerts.append(
                    AnomalyAlert(
                        endpoint=endpoint,
                        kind="error_rate",
                        observed=round(error_rate, 4),
                        baseline=round(baseline.error_rate, 4),
                        threshold=round(error_threshold, 4),
                        trace_ids=tuple(request.trace_id for request in group if request.error),
                    )
                )
        if self.alert is not None:
            for alert in alerts:
                self.alert(alert)
        return alerts

"""Detect input and embedding drift against a reference distribution.

The temporal dimension asks whether reliability holds over time. This package
compares a configurable reference window with the current traces, using PSI or
KS for scalar inputs and centroid cosine distance for embeddings. A breach
produces a report naming the affected trace ids and calls the optional alert
callback, so a monitor can page on the same value a test asserts.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

Method = Literal["psi", "ks", "embedding"]


class DriftError(ValueError):
    """A drift configuration or sample set is invalid."""


@dataclass(frozen=True)
class TraceSample:
    """One observed trace: a scalar input value or an embedding vector."""

    trace_id: str
    value: float | None = None
    embedding: Sequence[float] | None = None


@dataclass(frozen=True)
class DriftReport:
    method: str
    score: float
    threshold: float
    drifted: bool
    reference_size: int
    current_size: int
    affected_trace_ids: tuple[str, ...] = ()


def psi(reference: Sequence[float], current: Sequence[float], *, bins: int = 10) -> float:
    """Population Stability Index over equal-width bins across both samples."""
    if bins < 2:
        raise DriftError("bins must be at least 2")
    ref = _numbers(reference, "reference")
    cur = _numbers(current, "current")
    low = min(min(ref), min(cur))
    high = max(max(ref), max(cur))
    if high == low:
        return 0.0

    ref_counts = [0] * bins
    cur_counts = [0] * bins
    for values, counts in ((ref, ref_counts), (cur, cur_counts)):
        for value in values:
            index = int((value - low) / (high - low) * bins)
            counts[min(index, bins - 1)] += 1

    score = 0.0
    for ref_count, cur_count in zip(ref_counts, cur_counts, strict=True):
        ref_share = max(ref_count / len(ref), 1e-6)
        cur_share = max(cur_count / len(cur), 1e-6)
        score += (cur_share - ref_share) * math.log(cur_share / ref_share)
    return score


def ks(reference: Sequence[float], current: Sequence[float]) -> float:
    """Two-sample Kolmogorov-Smirnov distance between empirical distributions."""
    ref = sorted(_numbers(reference, "reference"))
    cur = sorted(_numbers(current, "current"))
    ref_i = cur_i = 0
    distance = 0.0
    for value in sorted(set(ref) | set(cur)):
        while ref_i < len(ref) and ref[ref_i] <= value:
            ref_i += 1
        while cur_i < len(cur) and cur[cur_i] <= value:
            cur_i += 1
        distance = max(distance, abs(ref_i / len(ref) - cur_i / len(cur)))
    return distance


def embedding_distance(
    reference: Sequence[Sequence[float]], current: Sequence[Sequence[float]]
) -> float:
    """Cosine distance between the two sample centroids."""
    ref = _vectors(reference, "reference")
    cur = _vectors(current, "current")
    if len(ref[0]) != len(cur[0]):
        raise DriftError("reference and current embeddings must have the same dimension")
    ref_centroid = _centroid(ref)
    cur_centroid = _centroid(cur)
    dot = sum(a * b for a, b in zip(ref_centroid, cur_centroid, strict=True))
    ref_norm = math.sqrt(sum(a * a for a in ref_centroid))
    cur_norm = math.sqrt(sum(a * a for a in cur_centroid))
    if ref_norm == 0 or cur_norm == 0:
        raise DriftError("embeddings must have non-zero norm")
    cosine = max(-1.0, min(1.0, dot / (ref_norm * cur_norm)))
    return 1.0 - cosine


class DriftDetector:
    """Compare current traces against the last `reference_window` reference traces."""

    def __init__(
        self,
        *,
        reference_window: int = 100,
        threshold: float = 0.2,
        method: Method = "psi",
        bins: int = 10,
        alert: Callable[[DriftReport], None] | None = None,
    ) -> None:
        if reference_window < 1:
            raise DriftError("reference_window must be at least 1")
        if threshold < 0:
            raise DriftError("threshold must be non-negative")
        if method not in ("psi", "ks", "embedding"):
            raise DriftError(f"unknown drift method: {method!r}")
        if bins < 2:
            raise DriftError("bins must be at least 2")
        self.reference_window = reference_window
        self.threshold = threshold
        self.method: Method = method
        self.bins = bins
        self.alert = alert
        self._reference: list[TraceSample] = []

    @property
    def reference_size(self) -> int:
        return len(self._reference)

    def fit(self, reference: Iterable[TraceSample]) -> DriftDetector:
        """Use the most recent `reference_window` samples as the reference set."""
        samples = list(reference)
        if not samples:
            raise DriftError("reference needs at least one sample")
        self._reference = samples[-self.reference_window :]
        self._validate(self._reference)
        return self

    def check(self, current: Iterable[TraceSample]) -> DriftReport:
        samples = list(current)
        if not self._reference:
            raise DriftError("fit a reference distribution first")
        if not samples:
            raise DriftError("current needs at least one sample")
        self._validate(samples)

        if self.method == "embedding":
            ref_vectors = _vectors([s.embedding for s in self._reference], "reference")
            cur_vectors = _vectors([s.embedding for s in samples], "current")
            score = embedding_distance(ref_vectors, cur_vectors)
            centroid = _centroid(ref_vectors)
            affected = tuple(
                sample.trace_id
                for sample in samples
                if _cosine_distance(centroid, list(sample.embedding or ())) > self.threshold
            )
        else:
            ref_values = _numbers([sample.value for sample in self._reference], "reference")
            cur_values = _numbers([sample.value for sample in samples], "current")
            score = (
                psi(ref_values, cur_values, bins=self.bins)
                if self.method == "psi"
                else ks(ref_values, cur_values)
            )
            low, high = min(ref_values), max(ref_values)
            affected = tuple(
                sample.trace_id
                for sample, value in zip(samples, cur_values, strict=True)
                if value < low or value > high
            )

        report = DriftReport(
            method=self.method,
            score=score,
            threshold=self.threshold,
            drifted=score >= self.threshold,
            reference_size=len(self._reference),
            current_size=len(samples),
            affected_trace_ids=affected,
        )
        if report.drifted and self.alert is not None:
            self.alert(report)
        return report

    def _validate(self, samples: Sequence[TraceSample]) -> None:
        if self.method == "embedding":
            _vectors([sample.embedding for sample in samples], "samples")
        else:
            _numbers([sample.value for sample in samples], "samples")


def _numbers(values: Iterable[float | None], name: str) -> list[float]:
    raw = list(values)
    if not raw or any(value is None for value in raw):
        raise DriftError(f"{name} needs a value on every sample")
    result = [float(value) for value in raw if value is not None]
    if any(not math.isfinite(value) for value in result):
        raise DriftError(f"{name} contains a non-finite value")
    return result


def _vectors(values: Iterable[Sequence[float] | None], name: str) -> list[list[float]]:
    raw = list(values)
    if not raw or any(vector is None for vector in raw):
        raise DriftError(f"{name} needs an embedding on every sample")
    vectors = [list(vector) for vector in raw if vector is not None]
    dimension = len(vectors[0])
    if dimension == 0 or any(len(vector) != dimension for vector in vectors):
        raise DriftError(f"{name} embeddings must have one non-zero dimension")
    if any(not math.isfinite(item) for vector in vectors for item in vector):
        raise DriftError(f"{name} contains a non-finite embedding value")
    return vectors


def _centroid(vectors: Sequence[Sequence[float]]) -> list[float]:
    dimension = len(vectors[0])
    return [sum(vector[index] for vector in vectors) / len(vectors) for index in range(dimension)]


def _cosine_distance(left: Sequence[float], right: Sequence[float]) -> float:
    dot = sum(a * b for a, b in zip(left, right, strict=True))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if left_norm == 0 or right_norm == 0:
        raise DriftError("embeddings must have non-zero norm")
    return 1.0 - max(-1.0, min(1.0, dot / (left_norm * right_norm)))


from .anomaly import AnomalyAlert as AnomalyAlert
from .anomaly import AnomalyDetector as AnomalyDetector
from .anomaly import AnomalyError as AnomalyError
from .anomaly import EndpointBaseline as EndpointBaseline
from .anomaly import ObservedRequest as ObservedRequest
from .anomaly import percentile as percentile

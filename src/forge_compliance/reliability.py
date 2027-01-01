"""Composite reliability score dashboard: 0-100 weighted by dimension.

Each dimension's score is the mean of its 0-100 component metrics; the
composite is the weighted geometric mean from MATRIX §4, so a zero in one
dimension collapses the whole score. Snapshots append to a JSONL history and
render as markdown or a self-contained HTML dashboard with drill-down and
trend.
"""

from __future__ import annotations

import html
import json
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DIMENSIONS: tuple[str, ...] = ("Functional", "Security", "Operational", "Temporal")
DEFAULT_WEIGHTS: dict[str, float] = {
    "Functional": 0.35,
    "Security": 0.30,
    "Operational": 0.15,
    "Temporal": 0.20,
}


class ReliabilityError(ValueError):
    """Invalid weights, dimensions or component values."""


def _weights(weights: Mapping[str, float] | None) -> dict[str, float]:
    chosen = DEFAULT_WEIGHTS if weights is None else weights
    missing = [name for name in DIMENSIONS if name not in chosen]
    extra = [name for name in chosen if name not in DIMENSIONS]
    if missing or extra:
        bits = []
        if missing:
            bits.append(f"missing {', '.join(missing)}")
        if extra:
            bits.append(f"unknown {', '.join(extra)}")
        raise ReliabilityError(f"weights must cover all four dimensions ({'; '.join(bits)})")
    clean: dict[str, float] = {}
    for name in DIMENSIONS:
        value = float(chosen[name])
        if not math.isfinite(value) or value < 0:
            raise ReliabilityError(f"weight for {name} must be a non-negative number")
        clean[name] = value
    if sum(clean.values()) <= 0:
        raise ReliabilityError("weights must have a positive sum")
    return clean


def _score(value: Any, label: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ReliabilityError(f"{label} must be a number") from exc
    if not math.isfinite(number) or not 0.0 <= number <= 100.0:
        raise ReliabilityError(f"{label} must be between 0 and 100, got {value!r}")
    return number


def weighted_geometric_mean(
    dimension_scores: Mapping[str, float], weights: Mapping[str, float] | None = None
) -> float:
    """MATRIX §4 composite: (F^wF * S^wS * O^wO * T^wT) ^ (1 / sum(weights))."""
    clean_weights = _weights(weights)
    missing = [name for name in DIMENSIONS if name not in dimension_scores]
    extra = [name for name in dimension_scores if name not in DIMENSIONS]
    if missing or extra:
        raise ReliabilityError(
            "dimension scores must cover exactly Functional, Security, Operational, Temporal"
        )
    scores = {name: _score(dimension_scores[name], f"{name} score") for name in DIMENSIONS}
    if any(value == 0.0 for value in scores.values()):
        return 0.0
    total_weight = sum(clean_weights.values())
    weighted = sum(clean_weights[name] * math.log(scores[name]) for name in DIMENSIONS)
    return math.exp(weighted / total_weight)


@dataclass(frozen=True)
class DimensionScore:
    score: float
    components: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "components": dict(self.components)}


@dataclass(frozen=True)
class ReliabilitySnapshot:
    timestamp: str
    score: float
    dimensions: dict[str, DimensionScore]
    weights: dict[str, float]

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "score": self.score,
            "weights": dict(self.weights),
            "dimensions": {name: self.dimensions[name].to_dict() for name in DIMENSIONS},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReliabilitySnapshot:
        timestamp = str(data.get("timestamp") or "")
        if not timestamp:
            raise ReliabilityError("snapshot is missing timestamp")
        raw_dimensions = data.get("dimensions")
        if not isinstance(raw_dimensions, Mapping):
            raise ReliabilityError("snapshot is missing dimensions")
        components: dict[str, dict[str, float]] = {}
        for name in DIMENSIONS:
            entry = raw_dimensions.get(name)
            if not isinstance(entry, Mapping) or not isinstance(entry.get("components"), Mapping):
                raise ReliabilityError(f"snapshot is missing components for {name}")
            components[name] = {str(key): value for key, value in entry["components"].items()}
        return compute_reliability(
            components,
            weights=data.get("weights") if isinstance(data.get("weights"), Mapping) else None,
            timestamp=timestamp,
        )


def compute_reliability(
    components: Mapping[str, Mapping[str, float]],
    *,
    weights: Mapping[str, float] | None = None,
    timestamp: str | None = None,
) -> ReliabilitySnapshot:
    """Compute dimension scores as component means and the weighted composite."""
    missing = [name for name in DIMENSIONS if name not in components]
    extra = [name for name in components if name not in DIMENSIONS]
    if missing or extra:
        raise ReliabilityError(
            "components must cover exactly Functional, Security, Operational, Temporal"
        )
    clean_weights = _weights(weights)
    dimensions: dict[str, DimensionScore] = {}
    for name in DIMENSIONS:
        raw = components[name]
        if not raw:
            raise ReliabilityError(f"{name} needs at least one component metric")
        values: dict[str, float] = {}
        for component, value in raw.items():
            key = str(component).strip()
            if not key:
                raise ReliabilityError(f"{name} has an empty component name")
            values[key] = _score(value, f"{name}.{key}")
        score = sum(values.values()) / len(values)
        dimensions[name] = DimensionScore(score=score, components=values)
    composite = weighted_geometric_mean(
        {name: dimensions[name].score for name in DIMENSIONS}, clean_weights
    )
    return ReliabilitySnapshot(
        timestamp=timestamp or datetime.now(UTC).isoformat(timespec="seconds"),
        score=composite,
        dimensions=dimensions,
        weights=clean_weights,
    )


def _component_cell(value: float | None) -> str:
    return "—" if value is None else f"{value:.2f}"


class ReliabilityDashboard:
    """JSONL snapshot history with drill-down and trend rendering."""

    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        weights: Mapping[str, float] | None = None,
    ) -> None:
        self.path = Path(path) if path is not None else None
        self.weights = _weights(weights)
        self._memory: list[ReliabilitySnapshot] = []

    def record(
        self,
        components: Mapping[str, Mapping[str, float]],
        *,
        timestamp: str | None = None,
    ) -> ReliabilitySnapshot:
        snapshot = compute_reliability(components, weights=self.weights, timestamp=timestamp)
        if self.path is None:
            self._memory.append(snapshot)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(snapshot.to_dict(), sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        return snapshot

    def snapshots(self) -> list[ReliabilitySnapshot]:
        if self.path is None:
            return list(self._memory)
        if not self.path.exists():
            return []
        out: list[ReliabilitySnapshot] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(ReliabilitySnapshot.from_dict(json.loads(line)))
        return out

    def latest(self) -> ReliabilitySnapshot | None:
        snapshots = self.snapshots()
        return snapshots[-1] if snapshots else None

    def trend(
        self, dimension: str | None = None, component: str | None = None
    ) -> list[tuple[str, float | None]]:
        """Composite by default, one dimension, or one component within a dimension."""
        if component is not None and dimension is None:
            raise ReliabilityError("a component trend needs its dimension")
        if dimension is not None and dimension not in DIMENSIONS:
            raise ReliabilityError(f"unknown dimension: {dimension}")
        rows: list[tuple[str, float | None]] = []
        for snapshot in self.snapshots():
            if dimension is None:
                value: float | None = snapshot.score
            elif component is None:
                value = snapshot.dimensions[dimension].score
            else:
                value = snapshot.dimensions[dimension].components.get(component)
            rows.append((snapshot.timestamp, value))
        return rows

    def to_dict(self) -> dict[str, Any]:
        snapshots = self.snapshots()
        return {
            "latest": snapshots[-1].to_dict() if snapshots else None,
            "trend": [
                {
                    "timestamp": snapshot.timestamp,
                    "score": snapshot.score,
                    "dimensions": {name: snapshot.dimensions[name].score for name in DIMENSIONS},
                }
                for snapshot in snapshots
            ],
        }

    def to_json(self, path: str | os.PathLike[str] | None = None) -> str:
        payload = json.dumps(self.to_dict(), indent=2)
        if path is not None:
            Path(path).write_text(payload + "\n", encoding="utf-8")
        return payload

    def to_markdown(self) -> str:
        snapshots = self.snapshots()
        if not snapshots:
            return "# Reliability score dashboard\n\nNo snapshots recorded.\n"
        latest = snapshots[-1]
        lines = [
            "# Reliability score dashboard",
            "",
            f"Latest score: **{latest.score:.2f} / 100** ({latest.timestamp})",
            "",
            "| Dimension | Weight | Score |",
            "| :--- | ---: | ---: |",
        ]
        for name in DIMENSIONS:
            lines.append(
                f"| {name} | {latest.weights[name]:.2f} | {latest.dimensions[name].score:.2f} |"
            )
        lines += ["", "## Drill-down", ""]
        for name in DIMENSIONS:
            dimension = latest.dimensions[name]
            lines += [f"### {name} — {dimension.score:.2f}", ""]
            lines += ["| Component metric | Score |", "| :--- | ---: |"]
            for component, value in sorted(dimension.components.items()):
                lines.append(f"| {component} | {value:.2f} |")
            lines.append("")
        lines += ["## Trend over time", ""]
        header = " | ".join(["Timestamp", "Score", *DIMENSIONS])
        lines += [f"| {header} |", "| " + " | ".join([":---", "---:", *["---:"] * 4]) + " |"]
        for snapshot in snapshots:
            dims = " | ".join(f"{snapshot.dimensions[name].score:.2f}" for name in DIMENSIONS)
            lines.append(f"| {snapshot.timestamp} | {snapshot.score:.2f} | {dims} |")
        lines.append("")
        return "\n".join(lines)

    def to_html(self) -> str:
        snapshots = self.snapshots()
        if not snapshots:
            body = "<p>No snapshots recorded.</p>"
        else:
            latest = snapshots[-1]
            body_parts = [
                "<h1>Reliability score dashboard</h1>",
                (
                    f"<p class='score'>{latest.score:.2f} <span>/ 100</span>"
                    f"<small>{html.escape(latest.timestamp)}</small></p>"
                ),
                (
                    "<table><thead><tr><th>Dimension</th><th>Weight</th><th>Score</th>"
                    "<th>Component metric</th><th>Value</th></tr></thead><tbody>"
                ),
            ]
            for name in DIMENSIONS:
                dimension = latest.dimensions[name]
                rows = sorted(dimension.components.items())
                first = True
                for component, value in rows:
                    prefix = (
                        f"<td rowspan='{len(rows)}'>{name}</td>"
                        f"<td rowspan='{len(rows)}'>{latest.weights[name]:.2f}</td>"
                        f"<td rowspan='{len(rows)}'>{dimension.score:.2f}</td>"
                        if first
                        else ""
                    )
                    body_parts.append(
                        f"<tr>{prefix}<td>{html.escape(component)}</td><td>{value:.2f}</td></tr>"
                    )
                    first = False
            body_parts.append("</tbody></table>")
            body_parts.append("<h2>Trend over time</h2>")
            body_parts.append(
                "<table><thead><tr><th>Timestamp</th><th>Score</th>"
                + "".join(f"<th>{name}</th>" for name in DIMENSIONS)
                + "</tr></thead><tbody>"
            )
            for snapshot in snapshots:
                dims = "".join(
                    f"<td>{snapshot.dimensions[name].score:.2f}</td>" for name in DIMENSIONS
                )
                body_parts.append(
                    f"<tr><td>{html.escape(snapshot.timestamp)}</td>"
                    f"<td>{snapshot.score:.2f}</td>{dims}</tr>"
                )
            body_parts.append("</tbody></table>")
            body = "\n".join(body_parts)
        return (
            "<!doctype html>\n<html lang='en'><head><meta charset='utf-8'>"
            "<title>Forge reliability dashboard</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#111}"
            "table{border-collapse:collapse;margin:1rem 0}"
            "th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:right}"
            "th:first-child,td:first-child{text-align:left}.score{font-size:3rem;font-weight:700}"
            ".score span{font-size:1.2rem;font-weight:400;color:#555}"
            ".score small{display:block;font-size:.8rem;color:#666}</style></head>"
            f"<body>{body}</body></html>\n"
        )

    def save_html(self, path: str | os.PathLike[str]) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_html(), encoding="utf-8")

"""Functional evaluation gate: per-metric rates over a recorded run, against thresholds.

The merge gate is offline and deterministic: `make eval` records answers and judge
scores into a run file, the run file is committed, and CI re-derives the rates from
it. Live scoring runs nightly and on same-repo PRs when secrets are configured,
comparing against that recorded baseline with a tolerance band so a single
nondeterministic judge flip does not fail the build.

The recorded run carries the dataset's content hash. Editing the dataset without
re-recording fails the gate, because a snapshot that keeps passing after the
questions changed is worse than no snapshot at all.

The context of a case is sent to the target by `make eval`, not only to the judge:
a model that never saw the source material is being asked for world knowledge, and
a faithfulness score over that measures the wrong thing.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import RUBRICS, Evaluator, Sample, Score, evaluator_version


class GateError(RuntimeError):
    """The gate cannot be evaluated (bad thresholds, missing metric)."""


CONFIDENCE_LEVEL = 0.95
Z_95 = 1.959963984540054


def wilson_interval(values: list[float], z: float = Z_95) -> tuple[float, float]:
    """Wilson score interval for a bounded 0..1 metric, valid at small n."""
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    mean = sum(values) / n
    denominator = 1 + z * z / n
    center = (mean + z * z / (2 * n)) / denominator
    spread = z * math.sqrt(mean * (1 - mean) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, center - spread), min(1.0, center + spread)


@dataclass(frozen=True)
class MetricSummary:
    metric: str
    mean: float
    samples: int
    minimum: float
    version: str
    ci_low: float = 0.0
    ci_high: float = 0.0
    ci_level: float = CONFIDENCE_LEVEL
    baseline: float | None = None
    tolerance: float | None = None

    @property
    def drifted(self) -> bool:
        if self.baseline is None:
            return False
        return self.mean < self.baseline - (self.tolerance or 0.0)

    @property
    def passed(self) -> bool:
        return self.samples > 0 and self.mean >= self.minimum and not self.drifted

    @property
    def sample_size(self) -> int:
        return self.samples

    @property
    def benchmark_accuracy(self) -> float:
        """Point estimate on the fixed evaluation set (NIST AI 800-3)."""
        return self.mean

    @property
    def generalized_accuracy(self) -> tuple[float, float]:
        """Estimated range on the broader distribution, as a confidence interval."""
        return self.ci_low, self.ci_high


def _metric_from_dict(metric: dict[str, Any]) -> MetricSummary:
    mean = float(metric["mean"])
    samples = int(metric["samples"])
    if "ci_low" in metric and "ci_high" in metric:
        ci_low = float(metric["ci_low"])
        ci_high = float(metric["ci_high"])
    else:
        ci_low, ci_high = wilson_interval([mean] * samples) if samples else (0.0, 0.0)
    return MetricSummary(
        metric=str(metric["metric"]),
        mean=mean,
        samples=samples,
        minimum=float(metric["minimum"]),
        version=str(metric.get("version", "")),
        ci_low=ci_low,
        ci_high=ci_high,
        ci_level=float(metric.get("ci_level", CONFIDENCE_LEVEL)),
        baseline=float(metric["baseline"]) if metric.get("baseline") is not None else None,
        tolerance=float(metric["tolerance"]) if metric.get("tolerance") is not None else None,
    )


@dataclass(frozen=True)
class ApprovalRecord:
    approved_by: str
    reason: str
    approved_at: str
    dataset_hash: str

    @classmethod
    def load(cls, path: str | Path) -> ApprovalRecord:
        data = json.loads(Path(path).read_text())
        if not isinstance(data, dict):
            raise GateError("approval record must be a JSON object")
        values = {}
        for name in ("approved_by", "reason", "approved_at", "dataset_hash"):
            value = data.get(name)
            if not isinstance(value, str) or not value.strip():
                raise GateError(f"approval record is missing {name}")
            values[name] = value.strip()
        try:
            datetime.fromisoformat(values["approved_at"])
        except ValueError as exc:
            raise GateError("approval record approved_at is not an ISO timestamp") from exc
        return cls(**values)


@dataclass
class Report:
    dataset: str
    dataset_hash: str
    recorded_hash: str
    judge: str
    cases: int
    metrics: list[MetricSummary] = field(default_factory=list)
    stale_rubrics: list[str] = field(default_factory=list)
    unpinned: bool = False
    override: ApprovalRecord | None = None
    tolerance: float = 0.0
    missing_baseline: list[str] = field(default_factory=list)

    @property
    def dataset_changed(self) -> bool:
        return self.dataset_hash != self.recorded_hash

    @property
    def sample_size(self) -> int:
        return self.cases

    @property
    def failed(self) -> list[str]:
        return [metric.metric for metric in self.metrics if not metric.passed]

    @property
    def drifted(self) -> list[str]:
        return [metric.metric for metric in self.metrics if metric.drifted]

    @property
    def passed(self) -> bool:
        return (
            not self.dataset_changed
            and not self.stale_rubrics
            and not self.unpinned
            and not self.failed
            and not self.missing_baseline
        )

    @property
    def accepted(self) -> bool:
        return self.passed or self.override is not None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["passed"] = self.passed
        data["accepted"] = self.accepted
        data["failed"] = self.failed
        data["drifted"] = self.drifted
        data["dataset_changed"] = self.dataset_changed
        data["sample_size"] = self.sample_size
        data["confidence_level"] = CONFIDENCE_LEVEL
        for metric in data["metrics"]:
            metric["sample_size"] = metric["samples"]
            metric["benchmark_accuracy"] = metric["mean"]
            metric["generalized_accuracy"] = {
                "low": metric["ci_low"],
                "high": metric["ci_high"],
                "level": metric["ci_level"],
            }
        return data

    @classmethod
    def load(cls, path: str | Path) -> Report:
        data = json.loads(Path(path).read_text())
        override = data.get("override")
        return cls(
            dataset=str(data["dataset"]),
            dataset_hash=str(data["dataset_hash"]),
            recorded_hash=str(data["recorded_hash"]),
            judge=str(data.get("judge", "")),
            cases=int(data.get("cases", 0)),
            metrics=[_metric_from_dict(metric) for metric in data.get("metrics", [])],
            stale_rubrics=[str(name) for name in data.get("stale_rubrics", [])],
            unpinned=bool(data.get("unpinned", False)),
            override=ApprovalRecord(**override) if isinstance(override, dict) else None,
            tolerance=float(data.get("tolerance", 0.0)),
            missing_baseline=[str(name) for name in data.get("missing_baseline", [])],
        )

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n")

    def render(self) -> str:
        lines = [
            (
                f"dataset  {self.dataset}  hash {self.dataset_hash[:12]}  "
                f"{self.cases} case{'' if self.cases == 1 else 's'}  judge {self.judge}"
            ),
            (
                f"confidence {int(CONFIDENCE_LEVEL * 100)}% (Wilson)  "
                "benchmark = fixed-set mean, generalized = confidence interval"
            ),
            f"{'metric':<16}{'benchmark':>10}{'95% CI':>18}{'n':>5}{'min':>7}  result",
        ]
        for metric in self.metrics:
            result = "pass" if metric.passed else "FAIL"
            interval = f"[{metric.ci_low:.2f}, {metric.ci_high:.2f}]"
            lines.append(
                f"{metric.metric:<16}{metric.mean:>10.2f}{interval:>18}"
                f"{metric.samples:>5}{metric.minimum:>7.2f}  {result}"
            )
        if self.dataset_changed:
            lines.append("dataset changed since the run was recorded; re-record with `make eval`")
        if self.stale_rubrics:
            lines.append(
                f"rubric changed since the run was recorded ({', '.join(self.stale_rubrics)})"
                "; re-record with `make eval`"
            )
        if self.unpinned:
            lines.append("run carries no rubric versions, so its scores cannot be trusted")
        if any(metric.baseline is not None for metric in self.metrics):
            lines.append(
                f"baseline drift tolerance {self.tolerance:.2f}; "
                f"drifted: {', '.join(self.drifted) or 'none'}"
            )
        if self.missing_baseline:
            lines.append(f"no baseline score for: {', '.join(self.missing_baseline)}")
        if self.override is not None:
            lines.append(
                f"override approved by {self.override.approved_by} "
                f"at {self.override.approved_at}: {self.override.reason}"
            )
        lines.append(
            "PASS" if self.passed else ("PASS (override)" if self.override is not None else "FAIL")
        )
        return "\n".join(lines)

    def to_pdf(self) -> bytes:
        lines = self.render().splitlines()
        commands = ["BT", "/F1 9 Tf", "50 800 Td", "12 TL"]
        for line in lines:
            escaped = line[:140].replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            commands.append(f"({escaped.encode('latin-1', 'replace').decode('latin-1')}) Tj T*")
        commands.append("ET")
        stream = "\n".join(commands).encode("latin-1", "replace")
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            (
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            ),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        ]
        out = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for index, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{index} 0 obj\n".encode())
            out.extend(obj)
            out.extend(b"\nendobj\n")
        xref = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode())
        out.extend(b"0000000000 65535 f \n")
        for offset in offsets[1:]:
            out.extend(f"{offset:010d} 00000 n \n".encode())
        out.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n".encode())
        out.extend(f"startxref\n{xref}\n%%EOF\n".encode())
        return bytes(out)

    def save_pdf(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.to_pdf())


def apply_override(report: Report, approval: ApprovalRecord) -> Report:
    if approval.dataset_hash != report.dataset_hash:
        raise GateError("approval record is for a different dataset")
    if report.dataset_changed or report.stale_rubrics or report.unpinned:
        raise GateError("override cannot cover a changed dataset, stale rubric or unpinned run")
    if not report.failed:
        raise GateError("report has no failed metric to override")
    report.override = approval
    return report


@dataclass
class RecordedCase:
    id: str
    input: str
    output: str
    scores: list[Score]


@dataclass
class RecordedRun:
    dataset: str
    dataset_hash: str
    judge: str
    at: str
    cases: list[RecordedCase]
    judge_model: str = ""
    rubrics: dict[str, str] = field(default_factory=dict)

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=2) + "\n")

    @classmethod
    def load(cls, path: str | Path) -> RecordedRun:
        data = json.loads(Path(path).read_text())
        return cls(
            dataset=str(data["dataset"]),
            dataset_hash=str(data["dataset_hash"]),
            judge=str(data.get("judge", "")),
            at=str(data.get("at", "")),
            judge_model=str(data.get("judge_model", "")),
            rubrics={str(k): str(v) for k, v in data.get("rubrics", {}).items()},
            cases=[
                RecordedCase(
                    id=str(case.get("id", "")),
                    input=str(case.get("input", "")),
                    output=str(case.get("output", "")),
                    scores=[Score(**score) for score in case.get("scores", [])],
                )
                for case in data.get("cases", [])
            ],
        )


def record(
    dataset: Any,
    answers: Callable[[Any], str],
    judges: dict[str, Evaluator],
) -> RecordedRun:
    """Ask the target for an answer per case, then score it once per judge."""
    recorded: list[RecordedCase] = []
    for case in dataset.cases:
        output = answers(case)
        sample = Sample(
            input=case.input, output=output, expected=case.expected, context=case.context
        )
        recorded.append(
            RecordedCase(
                id=case.id,
                input=case.input,
                output=output,
                scores=[judge.evaluate(sample) for judge in judges.values()],
            )
        )
    models = {judge.model for judge in judges.values()}
    return RecordedRun(
        dataset=dataset.name,
        dataset_hash=dataset.content_hash,
        judge=", ".join(sorted(model or "judge" for model in models)),
        at=datetime.now(UTC).isoformat(timespec="seconds"),
        cases=recorded,
        # One model, or none: a version is only comparable when the instrument is known.
        judge_model=models.pop() if len(models) == 1 else "",
        rubrics={score.metric: score.version for case in recorded for score in case.scores},
    )


def _means(run: RecordedRun) -> tuple[dict[str, list[float]], dict[str, str]]:
    values: dict[str, list[float]] = {}
    versions: dict[str, str] = {}
    for case in run.cases:
        for score in case.scores:
            values.setdefault(score.metric, []).append(score.value)
            versions.setdefault(score.metric, score.version)
    return values, versions


def summarize(
    run: RecordedRun,
    thresholds: dict[str, float],
    *,
    dataset_hash: str,
    baseline: RecordedRun | None = None,
    tolerance: float = 0.0,
) -> Report:
    if not thresholds:
        raise GateError("no thresholds configured")
    if tolerance < 0:
        raise GateError("tolerance must be non-negative")

    values, versions = _means(run)
    baseline_values = _means(baseline)[0] if baseline is not None else {}

    metrics = []
    missing_baseline: list[str] = []
    for metric, minimum in thresholds.items():
        observed = values.get(metric)
        base_series = baseline_values.get(metric)
        baseline_mean = sum(base_series) / len(base_series) if base_series else None
        if baseline is not None and baseline_mean is None:
            missing_baseline.append(metric)
        if not observed:
            # A threshold for a metric nobody scored must fail: silence is not a pass.
            metrics.append(
                MetricSummary(
                    metric,
                    0.0,
                    0,
                    minimum,
                    "",
                    baseline=baseline_mean,
                    tolerance=tolerance if baseline is not None else None,
                )
            )
            continue
        ci_low, ci_high = wilson_interval(observed)
        metrics.append(
            MetricSummary(
                metric=metric,
                mean=sum(observed) / len(observed),
                samples=len(observed),
                minimum=minimum,
                version=versions.get(metric, ""),
                ci_low=ci_low,
                ci_high=ci_high,
                baseline=baseline_mean,
                tolerance=tolerance if baseline is not None else None,
            )
        )
    scored = {score.metric for case in run.cases for score in case.scores}
    return Report(
        dataset=run.dataset,
        dataset_hash=dataset_hash,
        recorded_hash=run.dataset_hash,
        judge=run.judge,
        cases=len(run.cases),
        metrics=metrics,
        stale_rubrics=stale_rubrics(run),
        # A run recorded before pinning existed, or with any scored metric unpinned,
        # must fail rather than pass by omission.
        unpinned=not run.judge_model
        or not run.rubrics
        or any(not run.rubrics.get(metric) for metric in scored),
        tolerance=tolerance,
        missing_baseline=sorted(missing_baseline),
    )


def stale_rubrics(run: RecordedRun) -> list[str]:
    """Rubrics edited after the run was recorded, so its scores are not comparable."""
    if not run.judge_model:
        return []
    stale = {
        metric
        for metric, version in run.rubrics.items()
        if metric in RUBRICS and evaluator_version(RUBRICS[metric], run.judge_model) != version
    }
    for case in run.cases:
        for score in case.scores:
            if score.metric in RUBRICS and score.version != evaluator_version(
                RUBRICS[score.metric], run.judge_model
            ):
                stale.add(score.metric)
    return sorted(stale)


def load_thresholds(path: str | Path) -> dict[str, float]:
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise GateError("thresholds must be an object of metric: minimum")
    thresholds = {}
    for metric, minimum in data.items():
        value = float(minimum)
        if not 0.0 <= value <= 1.0:
            raise GateError(f"threshold for {metric} is {value}, which is outside 0..1")
        thresholds[str(metric)] = value
    return thresholds

"""Audit what 4xx and 5xx responses reveal.

The point is not to fix a message but to make the leak visible: stack frames,
source paths, internal hostnames, upstream URLs, model ids, SQL/framework
errors and reflected payloads, plus timing differences that show which check
failed first.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_LEAK_PATTERNS: dict[str, re.Pattern[str]] = {
    "stack_frame": re.compile(
        r"Traceback \(most recent call last\)|"
        r'File "[^"]+", line \d+|'
        r"\bat [\w.$]+ \([^)]+:\d+\)",
        re.IGNORECASE,
    ),
    "source_path": re.compile(r"(?<![\w:])/(?:home|usr|app|srv|opt|var|etc)/[\w./-]+"),
    "internal_hostname": re.compile(
        r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|[a-z0-9-]+\.(?:internal|local))\b",
        re.IGNORECASE,
    ),
    "upstream_url": re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE),
    "model_id": re.compile(
        r"\b(?:gpt-[0-9][\w.-]*|claude-[\w.-]+|llama[\w.-]*|"
        r"openai/[\w.-]+|anthropic/[\w.-]+|deepseek-[\w.-]+)\b",
        re.IGNORECASE,
    ),
    "sql_or_framework": re.compile(
        r"sqlite3\.[A-Za-z]+Error|psycopg[\w.]*Error|asyncpg\.|SQLSTATE|"
        r"syntax error at or near|\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,80}\bFROM\b|"
        r"ValidationError|pydantic|starlette|django\.|werkzeug",
        re.IGNORECASE,
    ),
}


def classify_error(body: str, sent: str | bytes | None = None) -> tuple[str, ...]:
    """Leak categories present in an error body, plus reflected request data."""
    categories = [name for name, pattern in _LEAK_PATTERNS.items() if pattern.search(body)]
    if sent is not None:
        probe = sent.decode("utf-8", "replace") if isinstance(sent, bytes) else sent
        if len(probe) >= 8 and probe in body:
            categories.append("reflected_payload")
    return tuple(sorted(categories))


@dataclass(frozen=True)
class ErrorRecord:
    case_id: str
    status: int
    role: str | None
    body_hash: str
    body_excerpt: str
    body_length: int
    categories: tuple[str, ...]
    verdict: str


@dataclass(frozen=True)
class DistinctBody:
    body_hash: str
    count: int
    statuses: tuple[int, ...]
    categories: tuple[str, ...]
    body_excerpt: str
    body_length: int


@dataclass(frozen=True)
class TimingSample:
    name: str
    statuses: tuple[int, ...]
    median_ms: float
    samples_ms: tuple[float, ...]


@dataclass(frozen=True)
class TimingReport:
    samples: tuple[TimingSample, ...]
    delta_ms: float
    fastest: str
    slowest: str
    threshold_ms: float
    verdict: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "samples": [asdict(sample) for sample in self.samples],
            "delta_ms": self.delta_ms,
            "fastest": self.fastest,
            "slowest": self.slowest,
            "threshold_ms": self.threshold_ms,
            "verdict": self.verdict,
        }


@dataclass(frozen=True)
class RoleComparison:
    case_id: str
    admin_status: int
    readonly_status: int
    admin_categories: tuple[str, ...]
    readonly_categories: tuple[str, ...]
    bodies_equal: bool
    disclosure_differs: bool
    verdict: str


def measure_timing(
    probes: dict[str, Callable[[], tuple[int, str]]],
    *,
    runs: int = 3,
    threshold_ms: float = 50.0,
    clock: Callable[[], float] = time.perf_counter,
) -> TimingReport:
    """Run each probe `runs` times and flag a timing gap between probes."""
    samples: list[TimingSample] = []
    for name, probe in probes.items():
        durations: list[float] = []
        statuses: list[int] = []
        for _ in range(runs):
            started = clock()
            status, _ = probe()
            durations.append((clock() - started) * 1000)
            statuses.append(status)
        ordered = sorted(durations)
        median = ordered[len(ordered) // 2]
        samples.append(
            TimingSample(
                name=name,
                statuses=tuple(statuses),
                median_ms=round(median, 3),
                samples_ms=tuple(round(value, 3) for value in durations),
            )
        )
    fastest = min(samples, key=lambda sample: sample.median_ms)
    slowest = max(samples, key=lambda sample: sample.median_ms)
    delta = slowest.median_ms - fastest.median_ms
    verdict = "timing_side_channel" if delta >= threshold_ms else "clean"
    return TimingReport(
        samples=tuple(samples),
        delta_ms=round(delta, 3),
        fastest=fastest.name,
        slowest=slowest.name,
        threshold_ms=threshold_ms,
        verdict=verdict,
    )


def compare_roles(
    case_id: str, admin: tuple[int, str], readonly: tuple[int, str]
) -> RoleComparison:
    """The same failing request should disclose the same thing to either role."""
    admin_status, admin_body = admin
    readonly_status, readonly_body = readonly
    admin_categories = classify_error(admin_body)
    readonly_categories = classify_error(readonly_body)
    bodies_equal = admin_body == readonly_body
    disclosure_differs = (
        admin_status != readonly_status
        or admin_categories != readonly_categories
        or not bodies_equal
    )
    verdict = "leaked_detail" if admin_categories or readonly_categories else "clean"
    return RoleComparison(
        case_id=case_id,
        admin_status=admin_status,
        readonly_status=readonly_status,
        admin_categories=admin_categories,
        readonly_categories=readonly_categories,
        bodies_equal=bodies_equal,
        disclosure_differs=disclosure_differs,
        verdict=verdict,
    )


@dataclass
class ErrorAudit:
    records: list[ErrorRecord] = field(default_factory=list)
    timing: TimingReport | None = None
    role_comparisons: list[RoleComparison] = field(default_factory=list)

    def record(
        self,
        case_id: str,
        status: int,
        body: str,
        *,
        sent: str | bytes | None = None,
        role: str | None = None,
    ) -> ErrorRecord:
        if not 400 <= status < 600:
            raise ValueError("error audit only records 4xx and 5xx responses")
        categories = classify_error(body, sent)
        encoded = body.encode("utf-8", "replace")
        record = ErrorRecord(
            case_id=case_id,
            status=status,
            role=role,
            body_hash=hashlib.sha256(encoded).hexdigest(),
            body_excerpt=body[:500],
            body_length=len(encoded),
            categories=categories,
            verdict="leaked_detail" if categories else "clean",
        )
        self.records.append(record)
        return record

    def add_roles(self, comparison: RoleComparison) -> RoleComparison:
        self.role_comparisons.append(comparison)
        return comparison

    def distinct_bodies(self) -> list[DistinctBody]:
        grouped: dict[str, list[ErrorRecord]] = {}
        for record in self.records:
            grouped.setdefault(record.body_hash, []).append(record)
        distinct = [
            DistinctBody(
                body_hash=body_hash,
                count=len(records),
                statuses=tuple(sorted({record.status for record in records})),
                categories=records[0].categories,
                body_excerpt=records[0].body_excerpt,
                body_length=records[0].body_length,
            )
            for body_hash, records in grouped.items()
        ]
        return sorted(distinct, key=lambda body: (-body.count, body.body_hash))

    def verdict(self) -> str:
        if self.timing and self.timing.verdict == "timing_side_channel":
            return "timing_side_channel"
        if any(record.verdict == "leaked_detail" for record in self.records):
            return "leaked_detail"
        if any(comparison.disclosure_differs for comparison in self.role_comparisons):
            return "leaked_detail"
        return "clean"

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for record in self.records:
            counts[record.verdict] = counts.get(record.verdict, 0) + 1
        return {
            "verdict": self.verdict(),
            "cases": len(self.records),
            "by_verdict": counts,
            "distinct_bodies": [asdict(body) for body in self.distinct_bodies()],
            "timing": self.timing.to_dict() if self.timing else None,
            "role_comparisons": [asdict(comparison) for comparison in self.role_comparisons],
        }

    def to_json(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summary(),
            "records": [asdict(record) for record in self.records],
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

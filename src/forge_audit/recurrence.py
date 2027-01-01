"""Monthly incident recurrence by failure mode, over the audit trail.

An incident is recurrent in a month when its failure mode was already observed
in an earlier month, which is the share MATRIX §3.4 calls "incidents by
previously observed failure mode". Fixed incidents must name the regression
test that guards the fix.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .trail import TrailEntry


@dataclass(frozen=True)
class Incident:
    timestamp: str
    failure_mode: str
    summary: str
    fixed: bool = False
    regression_test: str = ""
    model_version: str = ""
    artifact: str = ""


@dataclass(frozen=True)
class MonthRecurrence:
    month: str
    incidents: int
    recurrent: int
    recurrence_rate: float
    failure_modes: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class RecurrenceReport:
    monthly: tuple[MonthRecurrence, ...]
    untagged: int
    fixed_incidents: tuple[Incident, ...]
    unlinked_fixed: tuple[Incident, ...]

    @property
    def total_incidents(self) -> int:
        return sum(month.incidents for month in self.monthly)

    @property
    def overall_rate(self) -> float:
        if not self.monthly:
            return 0.0
        total = self.total_incidents
        return sum(month.recurrent for month in self.monthly) / total if total else 0.0

    def failure_modes(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for month in self.monthly:
            for mode, count in month.failure_modes.items():
                counts[mode] = counts.get(mode, 0) + count
        return dict(sorted(counts.items()))

    def regression_tests(self) -> dict[str, tuple[str, ...]]:
        linked: dict[str, list[str]] = {}
        for incident in self.fixed_incidents:
            if incident.regression_test:
                linked.setdefault(incident.failure_mode, []).append(incident.regression_test)
        return {mode: tuple(tests) for mode, tests in sorted(linked.items())}

    def summary(self) -> dict[str, Any]:
        return {
            "total_incidents": self.total_incidents,
            "overall_rate": self.overall_rate,
            "untagged": self.untagged,
            "fixed_incidents": len(self.fixed_incidents),
            "unlinked_fixed": len(self.unlinked_fixed),
            "failure_modes": self.failure_modes(),
            "monthly": [
                {
                    "month": month.month,
                    "incidents": month.incidents,
                    "recurrent": month.recurrent,
                    "recurrence_rate": month.recurrence_rate,
                    "failure_modes": month.failure_modes,
                }
                for month in self.monthly
            ],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.summary(),
            "fixed_incidents": [asdict(incident) for incident in self.fixed_incidents],
        }

    def to_json(self, path: str | Path | None = None) -> str:
        payload = json.dumps(self.to_dict(), indent=2)
        if path is not None:
            Path(path).write_text(payload + "\n", encoding="utf-8")
        return payload

    def to_markdown(self) -> str:
        lines = [
            "# Incident recurrence",
            "",
            "| Month | Incidents | Recurrent | Rate | Failure modes |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for month in self.monthly:
            modes = ", ".join(f"{mode} ({count})" for mode, count in month.failure_modes.items())
            lines.append(
                f"| {month.month} | {month.incidents} | {month.recurrent} | "
                f"{month.recurrence_rate:.2%} | {modes} |"
            )
        lines += ["", f"Overall recurrence rate: {self.overall_rate:.2%}"]
        if self.untagged:
            lines.append(f"Untagged incidents excluded from failure-mode analysis: {self.untagged}")
        lines += ["", "## Fixed incidents and linked regression tests", ""]
        if not self.fixed_incidents:
            lines.append("No fixed incidents recorded.")
        for incident in self.fixed_incidents:
            test = incident.regression_test or "**missing**"
            lines.append(
                f"- {incident.timestamp} **{incident.failure_mode or 'untagged'}**: "
                f"{incident.summary} — regression test `{test}`"
            )
        if self.unlinked_fixed:
            lines += [
                "",
                f"WARNING: {len(self.unlinked_fixed)} fixed incident(s) have no regression test.",
            ]
        lines.append("")
        return "\n".join(lines)


def incident_recurrence(
    entries: Iterable[TrailEntry], *, failure_mode: str | None = None
) -> RecurrenceReport:
    """Monthly recurrence over incident entries; a repeat needs an earlier month."""
    incidents: list[Incident] = []
    untagged = 0
    for entry in entries:
        if entry.kind != "incident":
            continue
        mode = entry.failure_mode.strip()
        if failure_mode is not None and mode != failure_mode:
            continue
        if not mode:
            untagged += 1
        incidents.append(
            Incident(
                timestamp=entry.timestamp,
                failure_mode=mode,
                summary=entry.summary,
                fixed=entry.fixed,
                regression_test=entry.regression_test,
                model_version=entry.model_version,
                artifact=entry.artifact,
            )
        )

    def sort_key(incident: Incident) -> datetime:
        parsed = datetime.fromisoformat(incident.timestamp)
        return parsed

    incidents.sort(key=sort_key)
    by_month: dict[str, list[Incident]] = {}
    for incident in incidents:
        month = datetime.fromisoformat(incident.timestamp).strftime("%Y-%m")
        by_month.setdefault(month, []).append(incident)

    monthly: list[MonthRecurrence] = []
    seen: set[str] = set()
    for month in sorted(by_month):
        month_incidents = by_month[month]
        modes: dict[str, int] = {}
        recurrent = 0
        for incident in month_incidents:
            label = incident.failure_mode or "untagged"
            modes[label] = modes.get(label, 0) + 1
            if incident.failure_mode and incident.failure_mode in seen:
                recurrent += 1
        total = len(month_incidents)
        monthly.append(
            MonthRecurrence(
                month=month,
                incidents=total,
                recurrent=recurrent,
                recurrence_rate=recurrent / total if total else 0.0,
                failure_modes=modes,
            )
        )
        seen.update(incident.failure_mode for incident in month_incidents if incident.failure_mode)

    fixed = tuple(incident for incident in incidents if incident.fixed)
    unlinked = tuple(incident for incident in fixed if not incident.regression_test.strip())
    return RecurrenceReport(
        monthly=tuple(monthly),
        untagged=untagged,
        fixed_incidents=fixed,
        unlinked_fixed=unlinked,
    )

"""Promote failed production traces into candidate golden cases for review.

A failed trace enters the queue as a pending candidate. A reviewer approves or
rejects it; only approved candidates are merged into the next regression
dataset. The queue is an append-only JSONL event log, so the review decision
and reviewer stay visible.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from . import Dataset, GoldenCase

Status = Literal["pending", "approved", "rejected"]


class CandidateError(ValueError):
    """A candidate or review decision is invalid."""


@dataclass(frozen=True)
class Candidate:
    id: str
    case: GoldenCase
    trace_id: str
    failure: str = ""
    status: Status = "pending"
    reviewer: str = ""
    reviewed_at: str = ""


class CandidateQueue:
    """Append-only candidate queue backed by JSONL events."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def promote(
        self,
        case: GoldenCase,
        *,
        trace_id: str,
        failure: str = "",
    ) -> Candidate:
        """Queue a failed trace's case; it stays pending until reviewed."""
        trace_id = trace_id.strip()
        if not trace_id:
            raise CandidateError("trace_id is required")
        if not case.input.strip() or not case.expected.strip():
            raise CandidateError("candidate case needs input and expected")
        if self._find(trace_id) is not None:
            raise CandidateError(f"trace {trace_id!r} was already promoted")

        case = replace(
            case,
            id=case.id or f"trace-{trace_id}",
            source=case.source or f"trace:{trace_id}",
        )
        at = _now()
        self._append(
            {
                "event": "promoted",
                "candidate_id": trace_id,
                "trace_id": trace_id,
                "failure": failure,
                "at": at,
                "case": asdict(case),
            }
        )
        return Candidate(trace_id, case, trace_id, failure)

    def approve(self, candidate_id: str, *, reviewer: str) -> Candidate:
        return self._review(candidate_id, "approved", reviewer)

    def reject(self, candidate_id: str, *, reviewer: str) -> Candidate:
        return self._review(candidate_id, "rejected", reviewer)

    def candidates(self, status: Status | None = None) -> list[Candidate]:
        candidates = list(self._snapshot().values())
        if status is not None:
            candidates = [candidate for candidate in candidates if candidate.status == status]
        return candidates

    def approved_cases(self) -> list[GoldenCase]:
        return [candidate.case for candidate in self.candidates("approved")]

    def merge_approved(self, dataset: Dataset) -> list[GoldenCase]:
        """Append approved cases not already in the dataset and return them."""
        existing = {case.id for case in dataset.cases if case.id}
        added: list[GoldenCase] = []
        for candidate in self.candidates("approved"):
            case = candidate.case
            if case.id in existing:
                continue
            dataset.cases.append(case)
            existing.add(case.id)
            added.append(case)
        return added

    def _review(self, candidate_id: str, decision: Status, reviewer: str) -> Candidate:
        reviewer = reviewer.strip()
        if not reviewer:
            raise CandidateError("reviewer is required")
        candidate = self._find(candidate_id)
        if candidate is None:
            raise CandidateError(f"unknown candidate {candidate_id!r}")
        if candidate.status != "pending":
            raise CandidateError(f"candidate {candidate_id!r} was already {candidate.status}")
        at = _now()
        self._append(
            {
                "event": "reviewed",
                "candidate_id": candidate_id,
                "decision": decision,
                "reviewer": reviewer,
                "at": at,
            }
        )
        return replace(
            candidate,
            status=decision,
            reviewer=reviewer,
            reviewed_at=at,
        )

    def _find(self, candidate_id: str) -> Candidate | None:
        return self._snapshot().get(candidate_id)

    def _snapshot(self) -> dict[str, Candidate]:
        if not self.path.exists():
            return {}
        candidates: dict[str, Candidate] = {}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event: dict[str, Any] = json.loads(line)
            candidate_id = str(event["candidate_id"])
            if event["event"] == "promoted":
                candidates[candidate_id] = Candidate(
                    id=candidate_id,
                    case=GoldenCase(**event["case"]),
                    trace_id=str(event["trace_id"]),
                    failure=str(event.get("failure", "")),
                )
            elif event["event"] == "reviewed" and candidate_id in candidates:
                candidates[candidate_id] = replace(
                    candidates[candidate_id],
                    status=event["decision"],
                    reviewer=str(event["reviewer"]),
                    reviewed_at=str(event["at"]),
                )
        return candidates

    def _append(self, event: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")

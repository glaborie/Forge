"""Append-only audit log for guardrail decisions, plus the model/evaluation trail.

`AuditLog` records guardrail decisions. `AuditTrail` uses the same hash chain and
head anchor for model changes, evaluation results and incidents, with filters
and exports by model version, date range and dimension.

Each record is one JSON line on disk. Records are hash-chained: every entry
carries the hash of its predecessor, so deleting, reordering or editing a line
breaks `verify()`. Each append also updates the `<path>.head` sidecar to the
newest hash, so `verify()` detects removal of trailing records or the whole
file. That makes the log tamper-evident, which is what an auditor can actually
check. `FileSink` is the local backend; `WormSink` ships sealed batches to S3
Object Lock storage, so the shipped copy is tamper-proof while its retention
and legal hold hold.

Stdlib only — an audit trail should not depend on a library upgrading.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

Action = Literal["allow", "block", "redact", "flag", "log"]

GENESIS = "0" * 64


@dataclass(frozen=True)
class Entry:
    """One guardrail decision, as written to disk."""

    timestamp: str
    input_hash: str
    policy: str
    action: str
    reason: str
    request_id: str | None
    tenant_id: str | None
    prev: str
    hash: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Entry:
        return cls(
            timestamp=data["timestamp"],
            input_hash=data["input_hash"],
            policy=data["policy"],
            action=data["action"],
            reason=data["reason"],
            request_id=data.get("request_id"),
            tenant_id=data.get("tenant_id"),
            prev=data["prev"],
            hash=data["hash"],
        )


class AuditLog:
    """Append-only hash-chained log over a pluggable sink (default: local JSONL)."""

    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        sink: Any | None = None,
    ) -> None:
        if (path is None) == (sink is None):
            raise ValueError("pass exactly one of path or sink")
        if sink is None:
            from .sinks import FileSink

            sink = FileSink(path)  # type: ignore[arg-type]
        self.sink = sink
        if hasattr(sink, "path"):
            self.path = sink.path
            self.head_path = sink.head_path

    def record(
        self,
        *,
        input_text: str,
        policy: str,
        action: Action,
        reason: str,
        request_id: str | None = None,
        tenant_id: str | None = None,
        timestamp: str | None = None,
    ) -> Entry:
        """Append one decision. `input_text` is hashed, never stored."""
        return self.sink.append(
            input_text=input_text,
            policy=policy,
            action=action,
            reason=reason,
            request_id=request_id,
            tenant_id=tenant_id,
            timestamp=timestamp,
        )

    def entries(self) -> list[Entry]:
        return self.sink.entries()

    def verify(self) -> None:
        """Raise ValueError if the chain is broken, altered or truncated."""
        self.sink.verify()

    def to_json(self, path: str | os.PathLike[str] | None = None) -> str:
        """Full export as a JSON array. Optionally written to `path`."""
        payload = json.dumps([asdict(entry) for entry in self.entries()], indent=2)
        if path is not None:
            Path(path).write_text(payload + "\n", encoding="utf-8")
        return payload

    def to_csv(self, path: str | os.PathLike[str]) -> None:
        fields = list(Entry.__dataclass_fields__)
        with Path(path).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for entry in self.entries():
                writer.writerow(asdict(entry))

    def ship(self, destination: Any, *, batch_size: int = 100) -> list[Any]:
        """Ship entries not yet sealed to a WORM sink, in contiguous batches."""
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        from .sinks import WormError

        entries = self.entries()
        last = destination.last_seal()
        start = 0
        if last is not None:
            hashes = [entry.hash for entry in entries]
            if last.terminal_hash not in hashes:
                raise WormError("local log does not contain the last shipped batch")
            start = hashes.index(last.terminal_hash) + 1
        seals = []
        for index in range(start, len(entries), batch_size):
            seals.append(destination.ship(entries[index : index + batch_size]))
        return seals

    def verify_shipped(self, destination: Any) -> None:
        """Verify the WORM copy against this log's head (detects a removed tail batch)."""
        entries = self.entries()
        destination.verify(expected_head=entries[-1].hash if entries else GENESIS)


def _digest(record: dict[str, Any]) -> str:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


from .recurrence import Incident as Incident
from .recurrence import MonthRecurrence as MonthRecurrence
from .recurrence import RecurrenceReport as RecurrenceReport
from .recurrence import incident_recurrence as incident_recurrence
from .sinks import BatchSeal as BatchSeal
from .sinks import FileSink as FileSink
from .sinks import S3Client as S3Client
from .sinks import Sink as Sink
from .sinks import WormError as WormError
from .sinks import WormSink as WormSink
from .trail import AuditTrail as AuditTrail
from .trail import TrailEntry as TrailEntry
from .trail import TrailKind as TrailKind

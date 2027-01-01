"""Append-only trail for model changes, evaluation results and incidents.

Same hash chain and ``.head`` anchor as ``AuditLog``: an edited, reordered,
removed or appended-over line fails ``verify()``. Records are filtered by model
version, date range and dimension, and exported as markdown, JSON or CSV.
"""

from __future__ import annotations

import csv
import fcntl
import json
import os
import threading
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from . import GENESIS, _digest

TrailKind = Literal["model_change", "evaluation", "incident"]
KINDS = ("model_change", "evaluation", "incident")


@dataclass(frozen=True)
class TrailEntry:
    timestamp: str
    kind: str
    model_version: str
    dimension: str
    summary: str
    artifact: str
    prev: str
    hash: str
    failure_mode: str = ""
    regression_test: str = ""
    fixed: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrailEntry:
        return cls(
            timestamp=data["timestamp"],
            kind=data["kind"],
            model_version=data.get("model_version", ""),
            dimension=data.get("dimension", ""),
            summary=data["summary"],
            artifact=data.get("artifact", ""),
            prev=data["prev"],
            hash=data["hash"],
            failure_mode=data.get("failure_mode", ""),
            regression_test=data.get("regression_test", ""),
            fixed=bool(data.get("fixed", False)),
        )


def _entry_dict(entry: TrailEntry) -> dict[str, Any]:
    """Hash payload; optional fields absent when empty, so older trails still verify."""
    data = asdict(entry)
    if not entry.failure_mode:
        data.pop("failure_mode", None)
    if not entry.regression_test:
        data.pop("regression_test", None)
    if not entry.fixed:
        data.pop("fixed", None)
    return data


def _as_time(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


class AuditTrail:
    """Append-only JSONL trail, safe across threads and processes."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self.head_path = Path(str(self.path) + ".head")
        self._lock = threading.Lock()

    def record(
        self,
        *,
        kind: TrailKind,
        summary: str,
        model_version: str = "",
        dimension: str = "",
        artifact: str = "",
        timestamp: str | None = None,
        failure_mode: str = "",
        regression_test: str = "",
        fixed: bool = False,
    ) -> TrailEntry:
        if kind not in KINDS:
            raise ValueError(f"unknown trail kind: {kind!r}; expected one of {', '.join(KINDS)}")
        if not summary.strip():
            raise ValueError("summary must not be empty")
        failure_mode = failure_mode.strip()
        regression_test = regression_test.strip()
        if kind != "incident" and (failure_mode or regression_test or fixed):
            raise ValueError("failure_mode, regression_test and fixed apply to incidents only")
        fixed = bool(fixed or regression_test)
        if fixed and not regression_test:
            raise ValueError("a fixed incident must link a regression_test")
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                prev = self._last_hash()
                entry = TrailEntry(
                    timestamp=timestamp or datetime.now(UTC).isoformat(timespec="milliseconds"),
                    kind=kind,
                    model_version=model_version,
                    dimension=dimension,
                    summary=summary,
                    artifact=artifact,
                    prev=prev,
                    hash="",
                    failure_mode=failure_mode,
                    regression_test=regression_test,
                    fixed=fixed,
                )
                payload = _entry_dict(entry)
                entry = TrailEntry(**{**asdict(entry), "hash": _digest(payload)})
                handle.write(json.dumps(asdict(entry), sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
                self._write_head(entry.hash)
                return entry
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def record_incident(
        self,
        *,
        failure_mode: str,
        summary: str,
        regression_test: str = "",
        fixed: bool = False,
        model_version: str = "",
        dimension: str = "",
        artifact: str = "",
        timestamp: str | None = None,
    ) -> TrailEntry:
        """Append a tagged incident; a fixed incident requires a regression test."""
        if not failure_mode.strip():
            raise ValueError("an incident must be tagged with a failure_mode")
        return self.record(
            kind="incident",
            summary=summary,
            model_version=model_version,
            dimension=dimension,
            artifact=artifact,
            timestamp=timestamp,
            failure_mode=failure_mode,
            regression_test=regression_test,
            fixed=fixed,
        )

    def _write_head(self, head: str) -> None:
        temporary = self.head_path.with_name(self.head_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(head + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.head_path)

    def _read_head(self) -> str | None:
        if not self.head_path.exists():
            return None
        value = self.head_path.read_text(encoding="utf-8").strip()
        return value or None

    def _all(self) -> list[TrailEntry]:
        return [
            TrailEntry.from_dict(json.loads(line))
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def entries(
        self,
        *,
        model_version: str | None = None,
        dimension: str | None = None,
        kind: str | None = None,
        start: str | datetime | None = None,
        end: str | datetime | None = None,
    ) -> list[TrailEntry]:
        """Return records matching every provided filter, oldest first."""
        start_at = _as_time(start) if start is not None else None
        end_at = _as_time(end) if end is not None else None
        kept: list[TrailEntry] = []
        for entry in self._all():
            if model_version is not None and entry.model_version != model_version:
                continue
            if dimension is not None and entry.dimension != dimension:
                continue
            if kind is not None and entry.kind != kind:
                continue
            when = _as_time(entry.timestamp)
            if start_at is not None and when < start_at:
                continue
            if end_at is not None and when > end_at:
                continue
            kept.append(entry)
        return kept

    def verify(self) -> None:
        """Raise ValueError if the chain is broken, altered or truncated."""
        entries = self._all()
        prev = GENESIS
        for number, entry in enumerate(entries, start=1):
            if entry.prev != prev:
                raise ValueError(
                    f"record {number}: broken chain, prev={entry.prev!r} expected {prev!r}"
                )
            payload = {**_entry_dict(entry), "hash": ""}
            if _digest(payload) != entry.hash:
                raise ValueError(f"record {number}: hash mismatch, the record was modified")
            prev = entry.hash
        head = self._read_head()
        if prev != GENESIS and head is None:
            raise ValueError("missing head anchor; cannot detect removal of trailing records")
        if head is not None and prev != head:
            raise ValueError(
                f"head mismatch: chain ends at {prev!r}, anchor is {head!r}; records were removed"
            )

    def to_json(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        model_version: str | None = None,
        dimension: str | None = None,
        start: str | datetime | None = None,
        end: str | datetime | None = None,
    ) -> str:
        entries = self.entries(
            model_version=model_version, dimension=dimension, start=start, end=end
        )
        payload = json.dumps([asdict(entry) for entry in entries], indent=2)
        if path is not None:
            Path(path).write_text(payload + "\n", encoding="utf-8")
        return payload

    def to_csv(
        self,
        path: str | os.PathLike[str],
        *,
        model_version: str | None = None,
        dimension: str | None = None,
        start: str | datetime | None = None,
        end: str | datetime | None = None,
    ) -> None:
        entries = self.entries(
            model_version=model_version, dimension=dimension, start=start, end=end
        )
        fields = list(TrailEntry.__dataclass_fields__)
        with Path(path).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for entry in entries:
                writer.writerow(asdict(entry))

    def recurrence(self, *, failure_mode: str | None = None) -> Any:
        """Monthly incident recurrence rate by failure mode."""
        from .recurrence import incident_recurrence

        return incident_recurrence(self.entries(kind="incident"), failure_mode=failure_mode)

    def to_markdown(
        self,
        *,
        model_version: str | None = None,
        dimension: str | None = None,
        start: str | datetime | None = None,
        end: str | datetime | None = None,
    ) -> str:
        entries = self.entries(
            model_version=model_version, dimension=dimension, start=start, end=end
        )
        lines = [
            "# Model and evaluation audit trail",
            "",
            "| Timestamp | Kind | Model version | Dimension | Summary | Artifact |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for entry in entries:
            cells = [
                entry.timestamp,
                entry.kind,
                entry.model_version,
                entry.dimension,
                entry.summary,
                entry.artifact,
            ]
            lines.append("| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |")
        lines += ["", f"{len(entries)} record(s).", ""]
        return "\n".join(lines)

    def _last_hash(self) -> str:
        if not self.path.stat().st_size:
            return GENESIS
        with self.path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            position = handle.tell()
            chunk = min(4096, position)
            handle.seek(position - chunk)
            last = handle.read().decode("utf-8").strip().splitlines()[-1]
        return json.loads(last)["hash"]

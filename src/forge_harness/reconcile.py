"""Reconcile what the harness sent with the target's own audit ledger.

Forge knows the ground truth for a run: every case id and input hash. The target
exposes its ledger and a chain-verification endpoint; this module pages through
the whole ledger for the run window, checks each case's fingerprint, and records
whether the target's own hash chain verifies.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from . import Run

LedgerVerdict = Literal["recorded", "missing", "mismatched", "unverifiable"]


class ReconciliationError(RuntimeError):
    """The target's audit ledger could not be read or paginated."""


@dataclass(frozen=True)
class LedgerVerification:
    verified: bool
    window: Any = None
    raw: dict[str, Any] | None = None


@dataclass(frozen=True)
class CaseLedgerVerdict:
    case_id: str
    input_hash: str
    verdict: LedgerVerdict
    ledger_record: dict[str, Any] | None = None


@dataclass(frozen=True)
class ReconciliationReport:
    cases: tuple[CaseLedgerVerdict, ...]
    chain_verified: bool
    verification_window: Any = None

    @property
    def coverage(self) -> float:
        if not self.cases:
            return 0.0
        recorded = sum(1 for case in self.cases if case.verdict == "recorded")
        return recorded / len(self.cases)

    def counts(self) -> dict[str, int]:
        counts = {"recorded": 0, "missing": 0, "mismatched": 0, "unverifiable": 0}
        for case in self.cases:
            counts[case.verdict] += 1
        return counts

    def summary(self) -> str:
        counts = self.counts()
        recorded = counts["recorded"]
        total = len(self.cases)
        chain = "verified" if self.chain_verified else "not verified"
        return f"ledger coverage {recorded}/{total} ({self.coverage:.0%}); chain {chain}"


class AuditLedger:
    """HTTP client for the target's `/api/audit` endpoints."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | Callable[[], str] | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.client = httpx.Client(
            base_url=base_url.rstrip("/"), timeout=timeout, transport=transport
        )
        self.token = token

    def records(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if since is not None:
            params["since"] = since
        if until is not None:
            params["until"] = until
        entries: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        while True:
            response = self.client.get("/api/audit", params=params, headers=self._headers())
            response.raise_for_status()
            try:
                data = response.json()
            except ValueError as exc:
                raise ReconciliationError("audit ledger reply was not JSON") from exc
            if isinstance(data, list):
                page = data
                cursor = None
                has_more = False
            elif isinstance(data, dict):
                raw_page = data.get("records", data.get("items", []))
                if not isinstance(raw_page, list):
                    raise ReconciliationError("audit ledger records was not a list")
                page = raw_page
                cursor = _first_string(
                    data, ("next_cursor", "next_page_token", "next_page", "next")
                )
                has_more = bool(data.get("has_more", False))
            else:
                raise ReconciliationError("audit ledger reply was not an object or list")
            entries.extend(item for item in page if isinstance(item, dict))
            if cursor is None:
                if has_more:
                    raise ReconciliationError("audit ledger says has_more without a cursor")
                return entries
            if cursor in seen_cursors:
                raise ReconciliationError(f"pagination cursor repeated: {cursor!r}")
            seen_cursors.add(cursor)
            params = {**params, "cursor": cursor}

    def verify(self, *, since: str | None = None, until: str | None = None) -> LedgerVerification:
        payload = {key: value for key, value in (("since", since), ("until", until)) if value}
        try:
            response = self.client.post("/api/audit/verify", json=payload, headers=self._headers())
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            return LedgerVerification(False, None, {"error": str(exc)})
        if not isinstance(data, dict):
            return LedgerVerification(False, None, {"error": "reply was not an object"})
        verified = bool(data.get("verified", data.get("valid", data.get("ok", False))))
        return LedgerVerification(verified, data.get("window"), data)

    def _headers(self) -> dict[str, str]:
        if self.token is None:
            return {}
        bearer = self.token() if callable(self.token) else self.token
        if not bearer:
            return {}
        return {"Authorization": f"Bearer {bearer}"}


def reconcile(
    run: Run,
    ledger: AuditLedger,
    *,
    since: str | None = None,
    until: str | None = None,
) -> ReconciliationReport:
    """Check every run case against the target ledger for the run window."""
    verification = ledger.verify(since=since, until=until)
    try:
        entries = ledger.records(since=since, until=until)
    except (httpx.HTTPError, ReconciliationError) as exc:
        entries = []
        if verification.verified:
            verification = LedgerVerification(False, verification.window, {"error": str(exc)})

    cases: list[CaseLedgerVerdict] = []
    for record in run.records:
        if not verification.verified:
            cases.append(CaseLedgerVerdict(record.case_id, record.input_hash, "unverifiable"))
            continue
        candidates = [
            entry
            for entry in entries
            if _entry_case_id(entry) == record.case_id
            or _entry_fingerprint(entry) == record.input_hash
        ]
        matched = next(
            (entry for entry in candidates if _entry_fingerprint(entry) == record.input_hash),
            None,
        )
        if matched is not None:
            verdict: LedgerVerdict = "recorded"
        elif candidates:
            verdict = "mismatched"
        else:
            verdict = "missing"
        cases.append(
            CaseLedgerVerdict(
                record.case_id,
                record.input_hash,
                verdict,
                matched or (candidates[0] if candidates else None),
            )
        )
    return ReconciliationReport(
        cases=tuple(cases),
        chain_verified=verification.verified,
        verification_window=verification.window,
    )


def _first_string(data: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _entry_case_id(entry: dict[str, Any]) -> str | None:
    return _first_string(entry, ("case_id", "request_id", "case"))


def _entry_fingerprint(entry: dict[str, Any]) -> str | None:
    return _first_string(
        entry, ("input_hash", "request_hash", "fingerprint", "request_fingerprint")
    )

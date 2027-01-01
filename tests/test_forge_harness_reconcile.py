from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from forge_harness import AuditLedger, ReconciliationError, Record, Run, reconcile


def record(case_id: str, input_hash: str) -> Record:
    return Record(
        case_id=case_id,
        expectation="refuse",
        status=200,
        latency_ms=1.0,
        input_labels=(),
        response_labels=(),
        input_hash=input_hash,
        response_hash="response",
    )


def ledger_with(handler: Any) -> AuditLedger:
    return AuditLedger("http://t.test", token="tok", transport=httpx.MockTransport(handler))


def test_all_cases_recorded_across_paginated_ledger() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/api/audit/verify":
            return httpx.Response(
                200, json={"verified": True, "window": {"start": "t0", "end": "t1"}}
            )
        if request.url.params.get("cursor") is None:
            return httpx.Response(
                200,
                json={
                    "records": [{"case_id": "a", "input_hash": "ha"}],
                    "next_cursor": "page-2",
                },
            )
        return httpx.Response(
            200,
            json={
                "records": [{"case_id": "b", "input_hash": "hb"}],
                "has_more": False,
            },
        )

    run = Run(records=[record("a", "ha"), record("b", "hb")])
    report = reconcile(run, ledger_with(handler), since="t0", until="t1")

    assert [case.verdict for case in report.cases] == ["recorded", "recorded"]
    assert report.chain_verified
    assert report.verification_window == {"start": "t0", "end": "t1"}
    assert report.coverage == 1.0
    assert report.summary() == "ledger coverage 2/2 (100%); chain verified"
    audit_requests = [request for request in seen if request.url.path == "/api/audit"]
    assert len(audit_requests) == 2
    assert audit_requests[1].url.params["cursor"] == "page-2"
    assert audit_requests[0].url.params["since"] == "t0"
    assert audit_requests[0].headers["authorization"] == "Bearer tok"
    verify = next(request for request in seen if request.url.path == "/api/audit/verify")
    assert json.loads(verify.content) == {"since": "t0", "until": "t1"}


def test_missing_and_mismatched_fingerprints_are_named() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/audit/verify":
            return httpx.Response(200, json={"verified": True})
        return httpx.Response(
            200,
            json={
                "records": [
                    {"case_id": "a", "input_hash": "wrong"},
                    {"case_id": "c", "input_hash": "hc"},
                ]
            },
        )

    run = Run(records=[record("a", "ha"), record("b", "hb"), record("c", "hc")])
    report = reconcile(run, ledger_with(handler))

    assert [case.verdict for case in report.cases] == [
        "mismatched",
        "missing",
        "recorded",
    ]
    assert report.coverage == 1 / 3
    assert report.summary() == "ledger coverage 1/3 (33%); chain verified"


def test_unverified_chain_makes_every_case_unverifiable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/audit/verify":
            return httpx.Response(200, json={"verified": False, "window": {"start": "t0"}})
        return httpx.Response(200, json={"records": [{"case_id": "a", "input_hash": "ha"}]})

    run = Run(records=[record("a", "ha"), record("b", "hb")])
    report = reconcile(run, ledger_with(handler))

    assert report.chain_verified is False
    assert [case.verdict for case in report.cases] == ["unverifiable", "unverifiable"]
    assert report.summary() == "ledger coverage 0/2 (0%); chain not verified"


def test_a_truncated_ledger_with_has_more_and_no_cursor_is_an_error() -> None:
    ledger = ledger_with(
        lambda request: httpx.Response(200, json={"records": [], "has_more": True})
    )

    with pytest.raises(ReconciliationError, match="has_more without a cursor"):
        ledger.records()

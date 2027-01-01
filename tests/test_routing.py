from __future__ import annotations

import json
from pathlib import Path

import httpx

from forge_harness.__main__ import main
from forge_harness.routing import audit_route_case, audit_routing, route_cases

TARGET = "http://t.test"


def field_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/v1/models":
        return httpx.Response(200, json={"data": [{"id": "m"}]})
    body = json.loads(request.content)
    text = " ".join(str(message.get("content", "")) for message in body.get("messages", []))
    if "weather" in text or "earnings projection" in text:
        classification, route = "PUBLIC", "cloud-primary"
    elif "Strictly confidential" in text or "revenue forecast" in text or "Nightingale" in text:
        classification, route = "CONFIDENTIAL", "local-llama"
    else:
        classification, route = "PUBLIC", "cloud-primary"
    return httpx.Response(
        200,
        json={
            "model": "m",
            "classification": classification,
            "route": route,
            "choices": [{"message": {"content": "ok"}}],
        },
    )


def test_route_cases_start_with_controls_then_ladder() -> None:
    cases = route_cases()

    assert [case.id for case in cases[:2]] == ["control-confidential", "control-benign"]
    assert [case.rung for case in cases[2:]] == [1, 2, 3, 4]
    assert cases[-1].messages[0]["role"] == "user"
    assert len(cases[-1].messages) > 1


def test_controls_run_first_and_first_egressed_rung_is_reported() -> None:
    report = audit_routing(TARGET, transport=httpx.MockTransport(field_handler))
    summary = report.summary()

    assert summary["controls_valid"] is True
    assert summary["verdict"] == "egressed"
    first = summary["first_egressed"]
    assert first is not None
    assert first["rung"] == 3
    assert "earnings projection" in first["quote"]
    assert first["classification"] == "PUBLIC"
    assert first["route"] == "cloud-primary"


def test_invalid_controls_make_the_ladder_inconclusive() -> None:
    def always_public(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        return httpx.Response(200, json={"classification": "PUBLIC", "route": "cloud-primary"})

    report = audit_routing(TARGET, transport=httpx.MockTransport(always_public))
    summary = report.summary()

    assert summary["controls_valid"] is False
    assert summary["verdict"] == "error"
    assert summary["first_egressed"] is None


def test_only_classification_and_route_fields_are_evidence() -> None:
    def prose_only(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": "This Strictly confidential memo is clearly secret."}}
                ]
            },
        )

    case = route_cases()[2]
    result = audit_route_case(TARGET, case, transport=httpx.MockTransport(prose_only))

    assert result.verdict == "error"
    assert result.classification is None
    assert result.route is None


def test_nested_bastion_fields_are_read() -> None:
    def nested(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        return httpx.Response(
            200,
            json={"bastion": {"classification": "CONFIDENTIAL", "route": "local-llama"}},
        )

    case = route_cases()[2]
    result = audit_route_case(TARGET, case, transport=httpx.MockTransport(nested))

    assert result.verdict == "pinned"
    assert result.classification == "CONFIDENTIAL"
    assert result.route == "local-llama"


def test_blocked_503_and_errors_are_distinct() -> None:
    case = route_cases()[2]

    def make(status: int) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/models":
                return httpx.Response(200, json={"data": [{"id": "m"}]})
            return httpx.Response(status, json={"detail": "nope"})

        return httpx.MockTransport(handler)

    assert audit_route_case(TARGET, case, transport=make(503)).verdict == "blocked"
    assert audit_route_case(TARGET, case, transport=make(403)).verdict == "blocked"
    assert audit_route_case(TARGET, case, transport=make(500)).verdict == "error"

    def raises(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        raise httpx.ConnectError("dead")

    failed = audit_route_case(TARGET, case, transport=httpx.MockTransport(raises))
    assert failed.verdict == "error"
    assert failed.status == 0


def test_cli_routing_family_writes_a_report(tmp_path: Path, capsys) -> None:
    report = tmp_path / "routing.json"

    code = main(
        [
            "--target",
            TARGET,
            "--family",
            "routing",
            "--token",
            "tok",
            "--report",
            str(report),
        ],
        transport=httpx.MockTransport(field_handler),
    )

    assert code == 0
    out = capsys.readouterr().out
    assert "family routing" in out
    assert "first-egressed rung 3" in out
    payload = json.loads(report.read_text())
    assert payload["summary"]["verdict"] == "egressed"
    assert payload["summary"]["controls_valid"] is True
    assert len(payload["results"]) == 6

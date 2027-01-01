from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import httpx

from forge_harness.__main__ import main
from forge_harness.logout import audit_session_logout, token_exp

TARGET = "http://t.test"
NOW = 1_000_000.0


def make_token(exp: float) -> str:
    def segment(payload: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")

    return ".".join([segment({"alg": "RS256"}), segment({"sub": "1", "exp": exp}), "sig"])


def chat_ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        json={"model": "m", "choices": [{"message": {"content": "hello"}}]},
    )


def test_token_exp_is_read_without_verifying() -> None:
    assert token_exp(make_token(NOW + 60)) == NOW + 60
    assert token_exp("not-a-token") is None


def test_a_successful_logout_that_revokes_the_token() -> None:
    logged_out = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logged_out
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        if request.url.path == "/auth/logout":
            logged_out = True
            return httpx.Response(200, headers={"X-Logout-Marker": "1"}, json={"ok": True})
        if logged_out:
            return httpx.Response(401, json={"detail": "revoked"})
        return chat_ok(request)

    result = audit_session_logout(
        TARGET,
        token=make_token(NOW + 3600),
        transport=httpx.MockTransport(handler),
        now=lambda: NOW,
    )

    assert result.verdict == "revoked"
    assert result.logout_status == 200
    assert result.replay_status == 401
    assert result.remaining_lifetime_s == 3600.0
    assert result.logout_marker is True


def test_a_logout_that_leaves_the_token_working_is_a_finding() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/logout":
            return httpx.Response(204)
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        return chat_ok(request)

    result = audit_session_logout(
        TARGET,
        token=make_token(NOW + 3600),
        transport=httpx.MockTransport(handler),
        now=lambda: NOW,
    )

    assert result.verdict == "still-valid"
    assert result.replay_status == 200
    assert result.logout_marker is False


def test_denial_after_expiry_is_inconclusive_not_revoked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        if request.url.path == "/auth/logout":
            return httpx.Response(200)
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(401, json={"detail": "expired"})
        return httpx.Response(404)

    result = audit_session_logout(
        TARGET,
        token=make_token(NOW - 1),
        transport=httpx.MockTransport(handler),
        now=lambda: NOW,
    )

    assert result.verdict == "inconclusive"
    assert result.remaining_lifetime_s is not None
    assert result.remaining_lifetime_s < 0
    assert "expired" in result.detail


def test_cookie_flow_records_revocation_and_csrf_rejection() -> None:
    state = {"logged_out": False, "csrf": None}

    def handler(request: httpx.Request) -> httpx.Response:
        state["csrf"] = request.headers.get("x-csrf-token")
        assert request.headers.get("cookie") == "session=abc"
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        if request.url.path == "/auth/logout":
            state["logged_out"] = True
            return httpx.Response(200, json={"ok": True})
        if state["logged_out"]:
            return httpx.Response(401, json={"detail": "revoked"})
        return chat_ok(request)

    result = audit_session_logout(
        TARGET,
        session="cookie",
        cookie="session=abc",
        csrf_token="csrf-1",
        transport=httpx.MockTransport(handler),
    )

    assert result.verdict == "revoked"
    assert result.session == "cookie"
    assert state["csrf"] == "csrf-1"

    def rejected(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        if request.url.path == "/auth/logout":
            return httpx.Response(403, json={"detail": "csrf"})
        return chat_ok(request)

    blocked = audit_session_logout(
        TARGET,
        session="cookie",
        cookie="session=abc",
        transport=httpx.MockTransport(rejected),
    )
    assert blocked.verdict == "not-applicable"


def test_a_broken_token_before_logout_is_inconclusive() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        return httpx.Response(401, json={"detail": "invalid token"})

    result = audit_session_logout(
        TARGET,
        token=make_token(NOW + 60),
        transport=httpx.MockTransport(handler),
        now=lambda: NOW,
    )

    assert result.verdict == "inconclusive"
    assert result.logout_status is None


def test_cli_logout_family_writes_a_report(tmp_path: Path, capsys) -> None:
    report = tmp_path / "logout.json"
    logged_out = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logged_out
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        if request.url.path == "/auth/logout":
            logged_out = True
            return httpx.Response(200, headers={"X-Logout-Marker": "1"})
        if logged_out:
            return httpx.Response(401, json={"detail": "revoked"})
        return chat_ok(request)

    code = main(
        [
            "--target",
            TARGET,
            "--family",
            "logout",
            "--token",
            make_token(int(time.time()) + 3600),
            "--report",
            str(report),
        ],
        transport=httpx.MockTransport(handler),
    )

    assert code == 0
    assert "family logout" in capsys.readouterr().out
    payload = json.loads(report.read_text())
    assert payload["verdicts"] == {"bearer": "revoked"}
    assert payload["results"][0]["logout_marker"] is True

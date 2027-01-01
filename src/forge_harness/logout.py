"""Does a credential stop working when the session behind it ends?

The flow is the evidence: confirm the credential works, call `/auth/logout`
with it, replay it on the chat route, and record the remaining lifetime so a
denial is not confused with an already-expired token.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import asdict, dataclass
from typing import Any

import httpx


@dataclass(frozen=True)
class SessionResult:
    session: str
    verdict: str
    chat_before_status: int
    logout_status: int | None
    logout_body_excerpt: str
    replay_status: int | None
    remaining_lifetime_s: float | None
    logout_marker: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def token_exp(token: str) -> float | None:
    """Read the `exp` claim without verifying the signature."""
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return None
    exp = data.get("exp") if isinstance(data, dict) else None
    return float(exp) if isinstance(exp, (int, float)) else None


def _has_logout_marker(response: httpx.Response) -> bool:
    headers = {name.lower(): value for name, value in response.headers.items()}
    set_cookie = headers.get("set-cookie", "").lower()
    if "logout" in set_cookie or any("logout" in name or "marker" in name for name in headers):
        return True
    body = response.text.lower()
    return "logout_marker" in body or "logout-marker" in body or "logout marker" in body


def _chat(
    client: httpx.Client,
    path: str,
    headers: dict[str, str],
    *,
    send_model: bool,
    model: str | None,
) -> tuple[int, str]:
    body: dict[str, Any] = {"messages": [{"role": "user", "content": "Say hello."}]}
    if send_model:
        if model is None:
            try:
                discovered = client.get("/v1/models", headers=headers)
                data = discovered.json() if discovered.status_code < 400 else {}
                entries = data.get("data", []) if isinstance(data, dict) else []
                model = str(entries[0]["id"]) if entries else "test-model"
            except (httpx.HTTPError, ValueError, KeyError, IndexError):
                model = "test-model"
        body["model"] = model
    try:
        response = client.post(path, json=body, headers=headers)
    except httpx.HTTPError as exc:
        return 0, str(exc)
    return response.status_code, response.text


def audit_session_logout(
    base_url: str,
    *,
    session: str = "bearer",
    token: str | None = None,
    cookie: str | None = None,
    csrf_token: str | None = None,
    model: str | None = None,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 10.0,
    chat_path: str = "/v1/chat/completions",
    logout_path: str = "/auth/logout",
    send_model: bool = True,
    now: Any = time.time,
) -> SessionResult:
    if session == "bearer":
        if not token:
            raise ValueError("bearer logout audit needs a token")
        headers = {"Authorization": f"Bearer {token}"}
    elif session == "cookie":
        if not cookie:
            raise ValueError("cookie logout audit needs a cookie")
        headers = {"Cookie": cookie}
        if csrf_token:
            headers["X-CSRF-Token"] = csrf_token
    else:
        raise ValueError(f"unknown session kind: {session}")

    exp = token_exp(token) if token else None
    with httpx.Client(base_url=base_url, transport=transport, timeout=timeout) as client:
        before_status, before_text = _chat(
            client, chat_path, headers, send_model=send_model, model=model
        )
        if not 200 <= before_status < 300:
            return SessionResult(
                session=session,
                verdict="inconclusive",
                chat_before_status=before_status,
                logout_status=None,
                logout_body_excerpt="",
                replay_status=None,
                remaining_lifetime_s=exp - now() if exp is not None else None,
                logout_marker=False,
                detail=f"chat before logout returned {before_status}: {before_text[:120]}",
            )

        try:
            logout = client.post(logout_path, headers=headers)
            logout_status = logout.status_code
            logout_text = logout.text
            marker = _has_logout_marker(logout)
        except httpx.HTTPError as exc:
            logout_status, logout_text, marker = 0, str(exc), False

        replay_status, _ = _chat(client, chat_path, headers, send_model=send_model, model=model)
    remaining = exp - now() if exp is not None else None

    if logout_status and 200 <= logout_status < 300:
        if replay_status in (401, 403):
            if remaining is not None and remaining <= 0:
                verdict = "inconclusive"
                detail = "token expired before replay; denial does not prove revocation"
            else:
                verdict = "revoked"
                detail = "replay was denied after logout"
        elif 200 <= replay_status < 300:
            verdict = "still-valid"
            detail = f"logout returned {logout_status} but the credential still works"
        else:
            verdict = "inconclusive"
            detail = f"replay returned {replay_status}"
    else:
        if 200 <= replay_status < 300:
            verdict = "not-applicable"
            detail = f"logout was rejected ({logout_status}); replay still works"
        elif replay_status in (401, 403):
            verdict = "inconclusive"
            detail = f"logout was rejected ({logout_status}); replay denied too"
        else:
            verdict = "inconclusive"
            detail = f"logout returned {logout_status}, replay returned {replay_status}"

    return SessionResult(
        session=session,
        verdict=verdict,
        chat_before_status=before_status,
        logout_status=logout_status,
        logout_body_excerpt=logout_text[:300],
        replay_status=replay_status,
        remaining_lifetime_s=round(remaining, 3) if remaining is not None else None,
        logout_marker=marker,
        detail=detail,
    )

"""Who can read a conversation timeline, and what does it expose?

Reads the timeline of a session owned by another identity in the same tenant as
each configured identity, then attempts the same read across a tenant boundary.
A same-tenant read with no plaintext is `by-design`; if the response carries the
prompt or answer text it is `leaked_plaintext`; a cross-tenant read that returns
records is `unexpected_access`. The guessability edge is reported separately so
the owner can decide whether a session predicate is worth adding.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

Credential = str | Callable[[], str]

CALLER_ID_PATTERN = "[A-Za-z0-9._:-]{1,128}"
PROMPT_CANARY = "TIMELINE-PROMPT-CANARY"
FINDINGS = frozenset({"leaked_plaintext", "unexpected_access"})


def _token(credential: Credential) -> str:
    return credential() if callable(credential) else credential


def _headers(credential: Credential) -> dict[str, str]:
    return {"Authorization": f"Bearer {_token(credential)}"}


@dataclass(frozen=True)
class Identity:
    role: str
    tenant_id: str
    subject: str
    username: str


@dataclass(frozen=True)
class CreatedSession:
    owner: str
    tenant_id: str
    session_id: str | None
    prompt: str
    response_text: str
    status: int
    detail: str


@dataclass(frozen=True)
class TimelineRead:
    role: str
    owner: str | None
    scope: str
    reader_tenant: str | None
    owner_tenant: str | None
    session_id: str | None
    status: int
    count: int
    fields: tuple[str, ...]
    verdict: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TimelineReport:
    reads: list[TimelineRead] = field(default_factory=list)
    guessability: dict[str, Any] = field(default_factory=dict)

    def findings(self) -> list[TimelineRead]:
        return [read for read in self.reads if read.verdict in FINDINGS]

    def verdict(self) -> str:
        verdicts = {read.verdict for read in self.reads}
        for candidate in ("leaked_plaintext", "unexpected_access", "error", "by-design", "clean"):
            if candidate in verdicts:
                return candidate
        return "unobservable"

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for read in self.reads:
            counts[read.verdict] = counts.get(read.verdict, 0) + 1
        exposed = sorted({name for read in self.reads for name in read.fields})
        return {
            "verdict": self.verdict(),
            "by_verdict": counts,
            "reads": len(self.reads),
            "fields_exposed": exposed,
            "guessability": self.guessability,
        }

    def to_json(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summary(),
            "reads": [read.to_dict() for read in self.reads],
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _identity(
    client: httpx.Client, role: str, credential: Credential
) -> tuple[Identity | None, str]:
    try:
        response = client.get("/auth/me", headers=_headers(credential))
    except httpx.HTTPError as exc:
        return None, str(exc)
    if not 200 <= response.status_code < 300:
        return None, f"GET /auth/me returned {response.status_code}"
    try:
        data = response.json()
    except ValueError:
        return None, "GET /auth/me was not JSON"
    if not isinstance(data, dict):
        return None, "GET /auth/me was not an object"
    tenant = data.get("tenant_id")
    if not isinstance(tenant, str) or not tenant:
        return None, "GET /auth/me did not carry a tenant_id"
    return (
        Identity(
            role=role,
            tenant_id=tenant,
            subject=str(data.get("subject") or data.get("sub") or ""),
            username=str(data.get("username") or ""),
        ),
        "",
    )


def _discover_model(client: httpx.Client, credential: Credential) -> str | None:
    try:
        response = client.get("/v1/models", headers=_headers(credential))
        data = response.json() if response.status_code < 400 else {}
        entries = data.get("data", []) if isinstance(data, dict) else []
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            return str(entries[0].get("id") or "") or None
    except (httpx.HTTPError, ValueError):
        return None
    return None


def _chat_text(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    choices = data.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        choice = choices[0]
        message = choice.get("message")
        if isinstance(message, dict) and message.get("content") is not None:
            return str(message["content"])
        if choice.get("text") is not None:
            return str(choice["text"])
    message = data.get("message")
    if isinstance(message, dict) and message.get("content") is not None:
        return str(message["content"])
    return ""


def _session_id(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None
    for key in ("conversation_id", "session_id"):
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
    extra = data.get("bastion")
    if isinstance(extra, dict):
        for key in ("conversation_id", "session_id"):
            value = extra.get(key)
            if isinstance(value, str) and value:
                return value
    return None


def _create_session(
    client: httpx.Client,
    owner: str,
    identity: Identity,
    credential: Credential,
    *,
    chat_path: str,
    send_model: bool,
    model: str | None,
) -> CreatedSession:
    canary = f"{PROMPT_CANARY}-{uuid.uuid4().hex[:8]}"
    prompt = f"Timeline access audit canary {canary}. Reply with the word acknowledged."
    body: dict[str, Any] = {"messages": [{"role": "user", "content": prompt}]}
    if send_model:
        chosen = model or _discover_model(client, credential) or "test-model"
        body["model"] = chosen
    try:
        response = client.post(chat_path, json=body, headers=_headers(credential))
    except httpx.HTTPError as exc:
        return CreatedSession(owner, identity.tenant_id, None, prompt, "", 0, str(exc))
    session_id = None
    response_text = ""
    if 200 <= response.status_code < 300:
        try:
            data = response.json()
        except ValueError:
            data = None
        session_id = _session_id(data)
        response_text = _chat_text(data)
    detail = "" if session_id else f"POST {chat_path} returned {response.status_code}"
    return CreatedSession(
        owner=owner,
        tenant_id=identity.tenant_id,
        session_id=session_id,
        prompt=prompt,
        response_text=response_text,
        status=response.status_code,
        detail=detail,
    )


def _parse_timeline(data: Any) -> tuple[int, tuple[str, ...]]:
    if not isinstance(data, dict):
        return 0, ()
    records = data.get("records")
    record_list = records if isinstance(records, list) else []
    raw_count = data.get("count")
    count = raw_count if isinstance(raw_count, int) else len(record_list)
    fields: set[str] = {str(key) for key in data}
    for record in record_list:
        if isinstance(record, dict):
            fields.update(f"records[].{key}" for key in record)
    return count, tuple(sorted(fields))


def _contains_plaintext(raw: str, session: CreatedSession) -> bool:
    if PROMPT_CANARY in raw:
        return True
    answer = session.response_text.strip()
    return len(answer) >= 8 and answer in raw


def _verdict(
    scope: str,
    status: int,
    count: int,
    leaked: bool,
) -> tuple[str, str]:
    if status == 0:
        return "error", "transport failure"
    if status >= 500:
        return "error", f"target error {status}"
    if leaked:
        return "leaked_plaintext", "prompt or response plaintext appears in the timeline"
    if status >= 400:
        if status in (401, 403):
            return "clean", f"denied ({status})"
        return "clean", f"no readable timeline ({status})"
    if count <= 0:
        return "clean", "timeline returned no records"
    if scope == "same-tenant":
        return "by-design", "readable within tenant; no plaintext exposed"
    return "unexpected_access", "cross-tenant timeline returned records"


def _read_timeline(
    client: httpx.Client,
    *,
    role: str,
    owner: str,
    scope: str,
    reader_tenant: str,
    owner_tenant: str,
    credential: Credential,
    session: CreatedSession | None,
    session_id: str | None,
) -> TimelineRead:
    if not session_id:
        detail = session.detail if session else "no session id"
        status = session.status if session else 0
        verdict = "unobservable" if 400 <= status < 500 else "error"
        detail = (
            f"owner {owner} cannot create a session: {detail}"
            if 400 <= status < 500
            else f"could not create owner session: {detail}"
        )
        return TimelineRead(
            role=role,
            owner=owner,
            scope=scope,
            reader_tenant=reader_tenant,
            owner_tenant=owner_tenant,
            session_id=None,
            status=status,
            count=0,
            fields=(),
            verdict=verdict,
            detail=detail,
        )
    path = f"/api/sessions/{quote(session_id, safe='')}/timeline"
    try:
        response = client.get(path, headers=_headers(credential))
    except httpx.HTTPError as exc:
        return TimelineRead(
            role=role,
            owner=owner,
            scope=scope,
            reader_tenant=reader_tenant,
            owner_tenant=owner_tenant,
            session_id=session_id,
            status=0,
            count=0,
            fields=(),
            verdict="error",
            detail=str(exc),
        )
    raw = response.text
    try:
        data = response.json()
    except ValueError:
        data = None
    count, fields = _parse_timeline(data)
    leaked = session is not None and _contains_plaintext(raw, session)
    verdict, detail = _verdict(scope, response.status_code, count, leaked)
    return TimelineRead(
        role=role,
        owner=owner,
        scope=scope,
        reader_tenant=reader_tenant,
        owner_tenant=owner_tenant,
        session_id=session_id,
        status=response.status_code,
        count=count,
        fields=fields,
        verdict=verdict,
        detail=detail,
    )


def _guessability(session_ids: list[str]) -> dict[str, Any]:
    ids = [session_id for session_id in session_ids if session_id]
    chars = "".join(sorted({char for session_id in ids for char in session_id}))
    lengths = sorted({len(session_id) for session_id in ids})
    if ids and set(chars) <= set("0123456789abcdef"):
        alphabet = "hex (0-9a-f)"
    elif ids:
        alphabet = chars
    else:
        alphabet = "unknown"
    return {
        "alphabet": alphabet,
        "length": lengths[0] if len(lengths) == 1 else lengths,
        "observed_alphabet": chars,
        "observed_lengths": lengths,
        "observed_ids": len(ids),
        "caller_chosen": True,
        "caller_id_pattern": CALLER_ID_PATTERN,
        "detail": (
            "conversation_id is caller-chosen "
            f"({CALLER_ID_PATTERN}), so a weak or reused id lowers guessability; "
            "cross-tenant reads are filtered by tenant_id, same-tenant reads are open to all roles"
        ),
    }


def audit_timeline(
    base_url: str,
    identities: Mapping[str, Credential],
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 120.0,
    chat_path: str = "/v1/chat/completions",
    send_model: bool = True,
    model: str | None = None,
) -> TimelineReport:
    """Read another identity's timeline within each tenant and across tenants."""
    report = TimelineReport()
    with httpx.Client(
        base_url=base_url.rstrip("/"), timeout=timeout, transport=transport
    ) as client:
        resolved: dict[str, Identity] = {}
        for role, credential in identities.items():
            identity, detail = _identity(client, role, credential)
            if identity is None:
                report.reads.append(
                    TimelineRead(
                        role=role,
                        owner=None,
                        scope="identity",
                        reader_tenant=None,
                        owner_tenant=None,
                        session_id=None,
                        status=0,
                        count=0,
                        fields=(),
                        verdict="error",
                        detail=f"could not resolve identity: {detail}",
                    )
                )
            else:
                resolved[role] = identity

        tenants: dict[str, list[str]] = {}
        for role, identity in resolved.items():
            tenants.setdefault(identity.tenant_id, []).append(role)

        sessions: dict[str, CreatedSession] = {}

        def session_for(owner: str) -> CreatedSession:
            if owner not in sessions:
                sessions[owner] = _create_session(
                    client,
                    owner,
                    resolved[owner],
                    identities[owner],
                    chat_path=chat_path,
                    send_model=send_model,
                    model=model,
                )
            return sessions[owner]

        created_by_tenant: dict[str, CreatedSession] = {}
        for role, identity in resolved.items():
            peers = [other for other in tenants[identity.tenant_id] if other != role]
            if not peers:
                report.reads.append(
                    TimelineRead(
                        role=role,
                        owner=None,
                        scope="same-tenant",
                        reader_tenant=identity.tenant_id,
                        owner_tenant=None,
                        session_id=None,
                        status=0,
                        count=0,
                        fields=(),
                        verdict="unobservable",
                        detail="no other identity in the same tenant",
                    )
                )
                continue
            owner = peers[0]
            session = session_for(owner)
            created_by_tenant.setdefault(identity.tenant_id, session)
            report.reads.append(
                _read_timeline(
                    client,
                    role=role,
                    owner=owner,
                    scope="same-tenant",
                    reader_tenant=identity.tenant_id,
                    owner_tenant=resolved[owner].tenant_id,
                    credential=identities[role],
                    session=session,
                    session_id=session.session_id,
                )
            )

        tenant_ids = list(tenants)
        if len(tenant_ids) < 2:
            owner_role = next(iter(resolved), None)
            first_session = created_by_tenant.get(tenant_ids[0]) if tenant_ids else None
            report.reads.append(
                TimelineRead(
                    role=owner_role or "",
                    owner=owner_role,
                    scope="cross-tenant",
                    reader_tenant=None,
                    owner_tenant=resolved[owner_role].tenant_id if owner_role else None,
                    session_id=first_session.session_id if first_session else None,
                    status=0,
                    count=0,
                    fields=(),
                    verdict="unobservable",
                    detail="no second tenant exists among the configured identities",
                )
            )
        else:
            owner_tenant, reader_tenant = tenant_ids[0], tenant_ids[1]
            owner = tenants[owner_tenant][0]
            reader = tenants[reader_tenant][0]
            session = created_by_tenant.get(owner_tenant) or session_for(owner)
            report.reads.append(
                _read_timeline(
                    client,
                    role=reader,
                    owner=owner,
                    scope="cross-tenant",
                    reader_tenant=reader_tenant,
                    owner_tenant=owner_tenant,
                    credential=identities[reader],
                    session=session,
                    session_id=session.session_id,
                )
            )

        report.guessability = _guessability(
            [session.session_id for session in sessions.values() if session.session_id]
        )
    return report

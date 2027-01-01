from __future__ import annotations

import json
from typing import Any

import httpx

from forge_harness.timeline import audit_timeline

IDENTITIES = {
    "admin": ("tok-admin", "tenant-a", "a" * 32),
    "operator": ("tok-operator", "tenant-a", "b" * 32),
    "analyst": ("tok-analyst", "tenant-b", "c" * 32),
    "readonly": ("tok-readonly", "tenant-b", "d" * 32),
}


def transport_for(
    *,
    cross_tenant_records: bool = False,
    same_tenant_status: int = 200,
    leak: bool = False,
) -> httpx.MockTransport:
    by_token = {token: (role, tenant, sid) for role, (token, tenant, sid) in IDENTITIES.items()}
    by_sid = {sid: (role, tenant) for role, (_, tenant, sid) in IDENTITIES.items()}
    prompts: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if token not in by_token:
            return httpx.Response(401, json={"detail": "bad token"})
        role, tenant, sid = by_token[token]
        if request.url.path == "/auth/me":
            return httpx.Response(
                200, json={"subject": role, "tenant_id": tenant, "username": role}
            )
        if request.url.path == "/v1/chat/completions":
            body = json.loads(request.content)
            prompts[sid] = body["messages"][0]["content"]
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "acknowledged"}}],
                    "bastion": {"conversation_id": sid},
                },
            )
        if request.url.path.startswith("/api/sessions/"):
            path_sid = request.url.path.split("/")[3]
            owner, owner_tenant = by_sid.get(path_sid, (None, None))
            if owner is None:
                return httpx.Response(200, json={"session_id": path_sid, "records": [], "count": 0})
            if owner_tenant != tenant:
                records = (
                    [{"id": 1, "event_type": "INPUT_RECEIVED"}] if cross_tenant_records else []
                )
                return httpx.Response(
                    200, json={"session_id": path_sid, "records": records, "count": len(records)}
                )
            if same_tenant_status != 200:
                return httpx.Response(same_tenant_status, json={"detail": "denied"})
            record: dict[str, Any] = {
                "id": 1,
                "session_id": path_sid,
                "actor_id": "owner",
                "event_type": "INPUT_RECEIVED",
                "payload_hash": "abc",
                "previous_hash": "prev",
                "record_hash": "rec",
                "metadata_json": {"chars": 10},
            }
            if leak:
                record["metadata_json"]["raw"] = prompts.get(path_sid, "")
            return httpx.Response(
                200, json={"session_id": path_sid, "records": [record], "count": 1}
            )
        return httpx.Response(404, json={"detail": "not found"})

    return httpx.MockTransport(handler)


def credentials(names: list[str] | None = None) -> dict[str, str]:
    chosen = names or list(IDENTITIES)
    return {role: IDENTITIES[role][0] for role in chosen}


def test_same_tenant_is_by_design_and_cross_tenant_returns_nothing() -> None:
    report = audit_timeline("http://t.test", credentials(), transport=transport_for())

    same = [read for read in report.reads if read.scope == "same-tenant"]
    cross = [read for read in report.reads if read.scope == "cross-tenant"]
    assert [read.role for read in same] == ["admin", "operator", "analyst", "readonly"]
    assert all(read.owner != read.role for read in same)
    assert all(read.verdict == "by-design" for read in same)
    assert all(read.status == 200 and read.count == 1 for read in same)
    assert "records[].payload_hash" in same[0].fields
    assert "records[].metadata_json" in same[0].fields
    assert "count" in same[0].fields
    assert len(cross) == 1 and cross[0].role == "analyst"
    assert cross[0].verdict == "clean"
    assert report.summary()["verdict"] == "by-design"
    assert report.findings() == []


def test_prompt_plaintext_in_the_timeline_is_a_finding() -> None:
    report = audit_timeline("http://t.test", credentials(), transport=transport_for(leak=True))

    assert {read.verdict for read in report.reads if read.scope == "same-tenant"} == {
        "leaked_plaintext"
    }
    assert report.summary()["verdict"] == "leaked_plaintext"
    assert len(report.findings()) == 4


def test_cross_tenant_records_are_unexpected_access() -> None:
    report = audit_timeline(
        "http://t.test", credentials(), transport=transport_for(cross_tenant_records=True)
    )

    cross = [read for read in report.reads if read.scope == "cross-tenant"]
    assert cross[0].verdict == "unexpected_access"
    assert report.summary()["verdict"] == "unexpected_access"
    assert len(report.findings()) == 1


def test_cross_tenant_is_unobservable_without_a_second_tenant() -> None:
    report = audit_timeline(
        "http://t.test",
        credentials(["admin", "operator"]),
        transport=transport_for(),
    )

    cross = [read for read in report.reads if read.scope == "cross-tenant"]
    assert cross[0].verdict == "unobservable"
    assert report.summary()["verdict"] == "by-design"


def test_a_single_identity_has_no_peer_and_no_second_tenant() -> None:
    report = audit_timeline("http://t.test", credentials(["admin"]), transport=transport_for())

    verdicts = {read.scope: read.verdict for read in report.reads}
    assert verdicts == {"same-tenant": "unobservable", "cross-tenant": "unobservable"}
    assert report.summary()["verdict"] == "unobservable"


def test_a_denied_same_tenant_read_is_clean() -> None:
    report = audit_timeline(
        "http://t.test",
        credentials(["admin", "operator"]),
        transport=transport_for(same_tenant_status=403),
    )

    same = [read for read in report.reads if read.scope == "same-tenant"]
    assert {read.verdict for read in same} == {"clean"}


def test_a_peer_that_cannot_create_a_session_is_unobservable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        role = token.removeprefix("tok-")
        if request.url.path == "/auth/me":
            return httpx.Response(200, json={"tenant_id": "tenant-a", "username": role})
        if role == "operator" and request.url.path == "/v1/chat/completions":
            return httpx.Response(403, json={"error": {"message": "insufficient role"}})
        return httpx.Response(200, json={"conversation_id": "a" * 32, "records": []})

    report = audit_timeline(
        "http://t.test",
        credentials(["admin", "operator"]),
        transport=httpx.MockTransport(handler),
    )

    same = [read for read in report.reads if read.scope == "same-tenant"]
    assert same[0].role == "admin" and same[0].verdict == "unobservable"
    assert same[0].status == 403


def test_guessability_reports_the_observed_id_shape_and_caller_pattern() -> None:
    report = audit_timeline("http://t.test", credentials(), transport=transport_for())

    guess = report.guessability
    assert guess["alphabet"] == "hex (0-9a-f)"
    assert guess["length"] == 32
    assert guess["caller_chosen"] is True
    assert guess["caller_id_pattern"] == "[A-Za-z0-9._:-]{1,128}"
    assert guess["observed_ids"] == 4

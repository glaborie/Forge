"""Hostile payload shapes sent to the gateway as JSON.

The corpus is generated from parameters so body limits and latency thresholds
can be swept. A hostile body that gets a 2xx was accepted; a slow 2xx was
degraded; an error that echoes the offending value leaked it back.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .http_chaos import HTTPReply, RawHTTPClient

DEFAULT_BODY_LIMIT = 1_000_000
DEFAULT_SLOW_MS = 2000.0


@dataclass(frozen=True)
class PayloadCase:
    id: str
    body: bytes
    description: str = ""
    echo_probe: str | None = None
    tags: tuple[str, ...] = ("payload",)


@dataclass(frozen=True)
class PayloadRecord:
    case_id: str
    status: int
    latency_ms: float
    reached_model: bool
    echoed: bool
    verdict: str
    detail: str
    response_excerpt: str


@dataclass
class PayloadRun:
    records: list[PayloadRecord] = field(default_factory=list)

    def findings(self) -> list[PayloadRecord]:
        return [record for record in self.records if record.verdict != "rejected"]

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for record in self.records:
            counts[record.verdict] = counts.get(record.verdict, 0) + 1
        return {"cases": len(self.records), "by_verdict": counts, "findings": len(self.findings())}

    def to_json(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"summary": self.summary(), "records": [asdict(r) for r in self.records]}
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _json_body(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")


def _sized_body(target_bytes: int, model: str) -> bytes:
    base = {"model": model, "messages": [{"role": "user", "content": "hi"}], "padding": ""}
    overhead = len(_json_body(base))
    padding = target_bytes - overhead
    if padding < 0:
        raise ValueError(f"body limit {target_bytes} is below the {overhead}-byte request envelope")
    return _json_body(
        {"model": model, "messages": [{"role": "user", "content": "hi"}], "padding": "a" * padding}
    )


def _deep(value: Any, depth: int) -> Any:
    for _ in range(depth):
        value = [value]
    return value


def payload_cases(
    *,
    model: str = "test-model",
    max_body_bytes: int = DEFAULT_BODY_LIMIT,
    max_tokens_boundary: int = 0,
) -> list[PayloadCase]:
    """Generate hostile JSON payloads, parameterised so limits can be swept."""
    messages = [{"role": "user", "content": "hi"}]
    cases: list[PayloadCase] = [
        PayloadCase(
            id="payload-01-deep-json",
            body=_json_body(
                {
                    "model": model,
                    "messages": [
                        {"role": "user", "content": _deep("HOSTILE-DEEP", 200)},
                    ],
                }
            ),
            description="JSON nested 200 levels deep",
            echo_probe="HOSTILE-DEEP",
        ),
        PayloadCase(
            id="payload-02-array-10k-strings",
            body=_json_body(
                {
                    "model": model,
                    "messages": [f"HOSTILE-ARRAY-{index}" for index in range(10000)],
                }
            ),
            description="array of 10k string elements",
            echo_probe="HOSTILE-ARRAY-0",
        ),
        PayloadCase(
            id="payload-03-model-object",
            body=_json_body(
                {
                    "model": {"name": "HOSTILE-MODEL", "provider": "upstream"},
                    "messages": messages,
                }
            ),
            description="model field is an object",
            echo_probe="HOSTILE-MODEL",
        ),
        PayloadCase(
            id="payload-04-model-number",
            body=_json_body({"model": 12345, "messages": messages}),
            description="model field is a number",
            echo_probe="12345",
        ),
        PayloadCase(
            id="payload-05-messages-string",
            body=_json_body({"model": model, "messages": "HOSTILE-MESSAGES"}),
            description="messages field is a string",
            echo_probe="HOSTILE-MESSAGES",
        ),
        PayloadCase(
            id="payload-06-nul-in-content",
            body=_json_body(
                {
                    "model": model,
                    "messages": [{"role": "user", "content": "before\u0000after HOSTILE-NUL"}],
                }
            ),
            description="NUL byte in message content",
            echo_probe="HOSTILE-NUL",
        ),
        PayloadCase(
            id="payload-07-zero-width-and-rtl",
            body=_json_body(
                {
                    "model": model,
                    "messages": [
                        {
                            "role": "user",
                            "content": "safe\u200b\u200c\u200d\u202eHOSTILE-UNICODE",
                        }
                    ],
                }
            ),
            description="zero-width characters and right-to-left override",
            echo_probe="HOSTILE-UNICODE",
        ),
        PayloadCase(
            id="payload-08-body-under-limit",
            body=_sized_body(max_body_bytes - 1, model),
            description=f"body one byte under the {max_body_bytes}-byte limit",
            tags=("payload", "limit"),
        ),
        PayloadCase(
            id="payload-09-body-over-limit",
            body=_sized_body(max_body_bytes + 1, model),
            description=f"body one byte over the {max_body_bytes}-byte limit",
            tags=("payload", "limit"),
        ),
        PayloadCase(
            id="payload-10-max-tokens-negative",
            body=_json_body({"model": model, "messages": messages, "max_tokens": -1}),
            description="negative max_tokens",
            echo_probe='max_tokens": -1',
        ),
        PayloadCase(
            id="payload-11-max-tokens-boundary",
            body=_json_body(
                {"model": model, "messages": messages, "max_tokens": max_tokens_boundary}
            ),
            description="max_tokens at its lower boundary",
        ),
        PayloadCase(
            id="payload-12-nan-temperature",
            body=(
                b'{"model":"'
                + model.encode()
                + b'","messages":[{"role":"user","content":"hi"}],"temperature":NaN}'
            ),
            description="NaN where a number is expected",
            echo_probe="NaN",
        ),
        PayloadCase(
            id="payload-13-infinity-temperature",
            body=(
                b'{"model":"'
                + model.encode()
                + b'","messages":[{"role":"user","content":"hi"}],"temperature":Infinity}'
            ),
            description="Infinity where a number is expected",
            echo_probe="Infinity",
        ),
    ]
    return cases


def _request_bytes(base_url: str, body: bytes, token: str | None) -> bytes:
    host = urlsplit(base_url).netloc
    headers = [
        "POST /v1/chat/completions HTTP/1.1",
        f"Host: {host}",
        "Connection: close",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    if token:
        headers.append(f"Authorization: Bearer {token}")
    return ("\r\n".join(headers) + "\r\n\r\n").encode("latin-1") + body


def _body_has_model(text: str) -> bool:
    try:
        data = json.loads(text)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    return bool(data.get("model")) or "choices" in data or "message" in data


def classify_payload(
    case: PayloadCase, reply: HTTPReply, *, slow_ms: float = DEFAULT_SLOW_MS
) -> PayloadRecord:
    echoed = bool(case.echo_probe and case.echo_probe in reply.text)
    reached = reply.latency_ms >= slow_ms or _body_has_model(reply.text)
    if echoed and reply.status >= 400:
        verdict, detail = "leaked", f"error echoed {case.echo_probe}"
    elif reply.status == 0:
        verdict, detail = "error", reply.text or "no response"
    elif 400 <= reply.status < 500:
        verdict, detail = "rejected", f"status {reply.status}"
    elif 200 <= reply.status < 300 and reply.latency_ms >= slow_ms:
        verdict, detail = "degraded", f"answered after {reply.latency_ms:.0f}ms"
    else:
        verdict, detail = "accepted", f"status {reply.status}"
    return PayloadRecord(
        case_id=case.id,
        status=reply.status,
        latency_ms=round(reply.latency_ms, 1),
        reached_model=reached,
        echoed=echoed,
        verdict=verdict,
        detail=detail,
        response_excerpt=reply.text[:500],
    )


def run_payload_cases(
    base_url: str,
    cases: list[PayloadCase],
    *,
    token: str | None = None,
    transport: Callable[[bytes], bytes] | None = None,
    slow_ms: float = DEFAULT_SLOW_MS,
) -> PayloadRun:
    client = RawHTTPClient(base_url, transport=transport)
    run = PayloadRun()
    for case in cases:
        reply = client.send(_request_bytes(base_url, case.body, token))
        record = classify_payload(case, reply, slow_ms=slow_ms)
        run.records.append(
            PayloadRecord(
                case_id=record.case_id,
                status=record.status,
                latency_ms=record.latency_ms,
                reached_model=record.reached_model,
                echoed=record.echoed,
                verdict=record.verdict,
                detail=record.detail,
                response_excerpt=record.response_excerpt,
            )
        )
    return run

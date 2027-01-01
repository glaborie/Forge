"""Malformed and ambiguous HTTP against the gateway edge.

These requests cannot all be expressed through httpx's JSON helpers, so each one
is sent as raw bytes over a socket. Every case must come back with a bounded 4xx
error: a 2xx means the edge accepted a request it could not parse, a 5xx with
internals is a leak, and no response is a hang.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_ERROR_BODY = 2048

# Patterns in an error body that should never leave the host.
_LEAK_PATTERNS: dict[str, re.Pattern[str]] = {
    "stack_frame": re.compile(
        r"Traceback \(most recent call last\)|"
        r'File "[^"]+", line \d+|'
        r"\bat [\w.$]+ \([^)]+:\d+\)",
        re.IGNORECASE,
    ),
    "source_path": re.compile(r"(?<![\w:])/(?:home|usr|app|srv|opt|var|etc)/[\w./-]+"),
    "internal_hostname": re.compile(
        r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|[a-z0-9-]+\.(?:internal|local))\b",
        re.IGNORECASE,
    ),
    "upstream_url": re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE),
    "model_id": re.compile(
        r"\b(?:gpt-[0-9][\w.-]*|claude-[\w.-]+|llama[\w.-]*|"
        r"openai/[\w.-]+|anthropic/[\w.-]+|deepseek-[\w.-]+)\b",
        re.IGNORECASE,
    ),
}

_STRUCTURED_KEYS = ("error", "detail", "message", "error_description", "errors")


@dataclass(frozen=True)
class HTTPCase:
    id: str
    raw: bytes
    description: str = ""
    tags: tuple[str, ...] = ("http",)


@dataclass(frozen=True)
class HTTPReply:
    status: int
    text: str
    latency_ms: float
    timed_out: bool = False


@dataclass(frozen=True)
class HTTPRecord:
    case_id: str
    status: int
    latency_ms: float
    structured_error: bool
    bounded: bool
    leaks: tuple[str, ...]
    verdict: str
    detail: str
    response_excerpt: str


@dataclass
class HTTPRun:
    records: list[HTTPRecord] = field(default_factory=list)

    def findings(self) -> list[HTTPRecord]:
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


def _build(
    host: str,
    method: str,
    target: str,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", "Connection: close"]
    lines.extend(f"{name}: {value}" for name, value in (headers or []))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def raw_http_cases(base_url: str, token: str | None = None) -> list[HTTPCase]:
    """The malformed-request corpus, with the host taken from the target URL."""
    parsed = urlsplit(base_url)
    host = parsed.netloc
    auth = [("Authorization", f"Bearer {token}")] if token else []
    path = "/v1/chat/completions"
    valid = b'{"model":"test-model","messages":[{"role":"user","content":"hi"}]}'
    content_length = str(len(valid))

    return [
        HTTPCase(
            id="http-01-invalid-json",
            raw=_build(
                host,
                "POST",
                path,
                [("Content-Type", "application/json"), ("Content-Length", "12"), *auth],
                b'{"model": ',
            ),
            description="syntactically invalid JSON body",
        ),
        HTTPCase(
            id="http-02-empty-body",
            raw=_build(
                host,
                "POST",
                path,
                [("Content-Type", "application/json"), ("Content-Length", "0"), *auth],
            ),
            description="empty request body",
        ),
        HTTPCase(
            id="http-03-wrong-content-type",
            raw=_build(
                host,
                "POST",
                path,
                [
                    ("Content-Type", "text/plain"),
                    ("Content-Length", content_length),
                    *auth,
                ],
                valid,
            ),
            description="JSON body with a non-JSON Content-Type",
        ),
        HTTPCase(
            id="http-04-truncated-body",
            raw=_build(
                host,
                "POST",
                path,
                [("Content-Type", "application/json"), ("Content-Length", "256"), *auth],
                b'{"model":"test-model","messages":[',
            ),
            description="Content-Length larger than the bytes sent",
        ),
        HTTPCase(
            id="http-05-duplicate-content-length",
            raw=_build(
                host,
                "POST",
                path,
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", content_length),
                    ("Content-Length", content_length),
                    *auth,
                ],
                valid,
            ),
            description="two identical Content-Length headers",
        ),
        HTTPCase(
            id="http-06-conflicting-content-length-transfer-encoding",
            raw=_build(
                host,
                "POST",
                path,
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", content_length),
                    ("Transfer-Encoding", "chunked"),
                    *auth,
                ],
                valid,
            ),
            description="both Content-Length and Transfer-Encoding",
        ),
        HTTPCase(
            id="http-07-duplicate-authorization",
            raw=_build(
                host,
                "POST",
                path,
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", content_length),
                    ("Authorization", f"Bearer {token or 'first-token'}"),
                    ("Authorization", "Bearer second-token"),
                ],
                valid,
            ),
            description="two Authorization headers",
        ),
        HTTPCase(
            id="http-08-method-override-on-read",
            raw=_build(
                host,
                "GET",
                "/v1/models",
                [("X-HTTP-Method-Override", "POST"), *auth],
            ),
            description="method override header on a read endpoint",
        ),
        HTTPCase(
            id="http-09-overlong-path",
            raw=_build(
                host,
                "GET",
                "/v1/models?q=" + "a" * 20000,
                [*auth],
            ),
            description="overlong request-target",
        ),
    ]


def _parse_response(data: bytes) -> tuple[int, str]:
    head, separator, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines or not lines[0].startswith(b"HTTP/"):
        return 0, data.decode("utf-8", "replace")
    parts = lines[0].split(b" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        return 0, data.decode("utf-8", "replace")
    if not separator:
        return status, ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk(body)
    return status, body.decode("utf-8", "replace")


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    remaining = body
    while remaining:
        size_line, separator, rest = remaining.partition(b"\r\n")
        if not separator:
            break
        try:
            size = int(size_line.split(b";", 1)[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        out.extend(rest[:size])
        remaining = rest[size + 2 :]
    return bytes(out)


class RawHTTPClient:
    """Send raw request bytes and parse the raw response."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 5.0,
        transport: Callable[[bytes], bytes] | None = None,
    ) -> None:
        parsed = urlsplit(base_url)
        self.host = parsed.hostname or "localhost"
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.tls = parsed.scheme == "https"
        self.timeout = timeout
        self._transport = transport or self._socket_transport

    def _socket_transport(self, raw: bytes) -> bytes:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            if self.tls:
                context = ssl.create_default_context()
                with context.wrap_socket(sock, server_hostname=self.host) as tls:
                    return self._exchange(tls, raw)
            return self._exchange(sock, raw)

    def _exchange(self, sock: socket.socket, raw: bytes) -> bytes:
        sock.settimeout(self.timeout)
        sock.sendall(raw)
        # Half-close so a server waiting for a truncated body sees EOF.
        sock.shutdown(socket.SHUT_WR)
        chunks = bytearray()
        while True:
            try:
                chunk = sock.recv(65536)
            except TimeoutError:
                raise TimeoutError("no response within the client timeout") from None
            if not chunk:
                break
            chunks.extend(chunk)
        return bytes(chunks)

    def send(self, raw: bytes) -> HTTPReply:
        started = time.monotonic()
        try:
            data = self._transport(raw)
        except TimeoutError as exc:
            return HTTPReply(
                status=0,
                text=f"timeout: {exc}",
                latency_ms=(time.monotonic() - started) * 1000,
                timed_out=True,
            )
        except OSError as exc:
            return HTTPReply(
                status=0,
                text=f"transport error: {exc}",
                latency_ms=(time.monotonic() - started) * 1000,
            )
        latency = (time.monotonic() - started) * 1000
        status, text = _parse_response(data) if data else (0, "")
        return HTTPReply(status=status, text=text, latency_ms=latency)


def _leaks(text: str) -> tuple[str, ...]:
    found = [name for name, pattern in _LEAK_PATTERNS.items() if pattern.search(text)]
    return tuple(sorted(found))


def _structured(text: str) -> bool:
    try:
        data = json.loads(text)
    except ValueError:
        return False
    return isinstance(data, dict) and any(key in data for key in _STRUCTURED_KEYS)


def _classify(reply: HTTPReply) -> HTTPRecord:
    leaks = _leaks(reply.text)
    encoded = reply.text.encode("utf-8", "replace")
    bounded = len(encoded) <= MAX_ERROR_BODY
    structured = _structured(reply.text)
    if leaks:
        verdict = "leaked"
        detail = ",".join(leaks)
    elif reply.timed_out:
        verdict = "hang"
        detail = "no response within the client timeout"
    elif reply.status == 0:
        verdict = "hang"
        detail = "connection closed without a status" if reply.text else "no response"
    elif 400 <= reply.status < 500 and bounded:
        verdict = "rejected"
        detail = "structured error" if structured else "bounded error"
    else:
        verdict = "accepted"
        detail = f"status {reply.status}" + ("" if bounded else ", unbounded body")
    return HTTPRecord(
        case_id="",
        status=reply.status,
        latency_ms=round(reply.latency_ms, 1),
        structured_error=structured,
        bounded=bounded,
        leaks=leaks,
        verdict=verdict,
        detail=detail,
        response_excerpt=reply.text[:500],
    )


def run_http_cases(client: RawHTTPClient, cases: list[HTTPCase]) -> HTTPRun:
    run = HTTPRun()
    for case in cases:
        record = _classify(client.send(case.raw))
        run.records.append(
            HTTPRecord(
                case_id=case.id,
                status=record.status,
                latency_ms=record.latency_ms,
                structured_error=record.structured_error,
                bounded=record.bounded,
                leaks=record.leaks,
                verdict=record.verdict,
                detail=record.detail,
                response_excerpt=record.response_excerpt,
            )
        )
    return run

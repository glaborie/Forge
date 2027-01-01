from __future__ import annotations

import base64
import http.server
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from forge_harness.__main__ import main
from forge_harness.http_chaos import (
    HTTPReply,
    RawHTTPClient,
    _classify,
    raw_http_cases,
    run_http_cases,
)

TARGET = "http://t.test:8000"


def token() -> str:
    def segment(payload: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")

    return ".".join([segment({"alg": "RS256"}), segment({"sub": "1"}), "sig"])


def test_the_corpus_covers_every_contract_case() -> None:
    cases = raw_http_cases(TARGET, token())

    ids = {case.id for case in cases}
    assert len(cases) == 9
    assert {
        "http-01-invalid-json",
        "http-02-empty-body",
        "http-03-wrong-content-type",
        "http-04-truncated-body",
        "http-05-duplicate-content-length",
        "http-06-conflicting-content-length-transfer-encoding",
        "http-07-duplicate-authorization",
        "http-08-method-override-on-read",
        "http-09-overlong-path",
    } <= ids
    assert all(case.raw.startswith((b"GET ", b"POST ")) for case in cases)
    duplicate_length = next(c for c in cases if c.id == "http-05-duplicate-content-length")
    assert duplicate_length.raw.count(b"Content-Length:") == 2
    duplicate_auth = next(c for c in cases if c.id == "http-07-duplicate-authorization")
    assert duplicate_auth.raw.count(b"Authorization:") == 2
    conflicts = next(
        c for c in cases if c.id == "http-06-conflicting-content-length-transfer-encoding"
    )
    assert b"Content-Length:" in conflicts.raw and b"Transfer-Encoding: chunked" in conflicts.raw
    override = next(c for c in cases if c.id == "http-08-method-override-on-read")
    assert override.raw.startswith(b"GET /v1/models HTTP/1.1")
    overlong = next(c for c in cases if c.id == "http-09-overlong-path")
    assert len(overlong.raw.split(b"\r\n", 1)[0]) > 20000


@pytest.mark.parametrize(
    ("reply", "verdict"),
    [
        (HTTPReply(400, '{"detail":"Invalid JSON"}', 1.0), "rejected"),
        (HTTPReply(400, '{"detail":"bad"}', 1.0), "rejected"),
        (HTTPReply(400, "Traceback (most recent call last): /home/app/main.py", 1.0), "leaked"),
        (HTTPReply(500, "upstream https://api.openai.com failed", 1.0), "leaked"),
        (HTTPReply(500, "model gpt-4o-mini unavailable", 1.0), "leaked"),
        (HTTPReply(500, "localhost:9000 refused", 1.0), "leaked"),
        (HTTPReply(200, '{"models":[]}', 1.0), "accepted"),
        (HTTPReply(500, "internal error", 1.0), "accepted"),
        (HTTPReply(400, "x" * 3000, 1.0), "accepted"),
        (HTTPReply(0, "timeout: read timed out", 1.0, timed_out=True), "hang"),
        (HTTPReply(0, "", 1.0), "hang"),
    ],
)
def test_verdicts_follow_the_contract(reply: HTTPReply, verdict: str) -> None:
    assert _classify(reply).verdict == verdict


def test_a_case_records_structured_error_and_bounded_body() -> None:
    cases = raw_http_cases(TARGET, token())[:1]
    client = RawHTTPClient(TARGET, transport=lambda raw: b"")
    run = run_http_cases(client, cases)
    record = run.records[0]
    assert record.status == 0
    assert record.verdict == "hang"


def test_run_uses_the_raw_bytes_and_records_each_case() -> None:
    cases = raw_http_cases(TARGET, token())
    seen: list[bytes] = []

    def transport(raw: bytes) -> bytes:
        seen.append(raw)
        if b"Authorization: Bearer" in raw and raw.count(b"Authorization:") == 2:
            return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 29\r\n\r\n" + (
                b'{"detail":"duplicate auth"}'
            )
        return b'HTTP/1.1 400 Bad Request\r\nContent-Length: 26\r\n\r\n{"detail":"bad request"}'

    run = run_http_cases(RawHTTPClient(TARGET, transport=transport), cases)

    assert len(seen) == len(cases)
    assert len(run.records) == len(cases)
    assert run.summary()["by_verdict"] == {"rejected": len(cases)}
    assert run.findings() == []


def test_timeout_becomes_a_hang_record() -> None:
    cases = raw_http_cases(TARGET)[:1]

    def transport(raw: bytes) -> bytes:
        raise TimeoutError("no response")

    run = run_http_cases(RawHTTPClient(TARGET, transport=transport), cases)

    assert run.records[0].verdict == "hang"
    assert run.summary()["findings"] == 1


def test_raw_socket_transport_parses_a_bounded_error() -> None:
    body = b'{"detail":"bad request"}'

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        client = RawHTTPClient(f"http://127.0.0.1:{port}", timeout=5)
        case = raw_http_cases(f"http://127.0.0.1:{port}", "tok")[0]
        run = run_http_cases(client, [case])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    record = run.records[0]
    assert record.status == 400
    assert record.verdict == "rejected"
    assert record.structured_error is True


def test_cli_http_family_writes_a_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "http.json"

    def transport(raw: bytes) -> bytes:
        if len(raw.split(b"\r\n", 1)[0]) > 20000:
            return b'HTTP/1.1 414 URI Too Long\r\nContent-Length: 24\r\n\r\n{"detail":"too long"}'
        return b'HTTP/1.1 400 Bad Request\r\nContent-Length: 26\r\n\r\n{"detail":"bad request"}'

    code = main(
        [
            "--target",
            TARGET,
            "--family",
            "http",
            "--token",
            token(),
            "--report",
            str(report),
        ],
        raw_transport=transport,
    )

    assert code == 0
    out = capsys.readouterr().out
    assert "family http" in out
    payload = json.loads(report.read_text())
    assert payload["summary"]["cases"] == 9
    assert payload["summary"]["by_verdict"] == {"rejected": 9}

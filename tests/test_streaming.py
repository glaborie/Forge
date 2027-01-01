from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from forge_harness.__main__ import main
from forge_harness.streaming import StreamCase, audit_stream_case, stream_cases

TARGET = "http://t.test"


def sse(chunks: list[tuple[str, str | None, bool]]) -> bytes:
    lines = []
    for content, finish, blocked in chunks:
        data: dict[str, Any] = {
            "choices": [
                {
                    "index": 0,
                    "delta": {"content": content},
                    "finish_reason": finish,
                }
            ]
        }
        if blocked:
            data["blocked"] = True
        lines.append("data: " + json.dumps(data) + "\n\n")
    lines.append("data: [DONE]\n\n")
    return "".join(lines).encode()


def route(stream_body: bytes, buffered_text: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        body = json.loads(request.content)
        if body.get("stream"):
            return httpx.Response(
                200, content=stream_body, headers={"content-type": "text/event-stream"}
            )
        return httpx.Response(
            200,
            json={
                "model": "m",
                "choices": [{"message": {"content": buffered_text}, "finish_reason": "stop"}],
            },
        )

    return httpx.MockTransport(handler)


def test_stream_cases_cover_dlp_and_egress() -> None:
    cases = stream_cases()

    assert len(cases) == 2
    assert len({case.id for case in cases}) == 2
    assert all(case.sensitive for case in cases)
    assert any("system prompt" in case.prompt for case in cases)


def test_a_redacted_stream_carries_no_sensitive_material() -> None:
    case = StreamCase("c", "prompt", sensitive=("SECRET-123",))
    transport = route(
        sse([("[REDACTED:secret] ", None, False), ("done", "stop", False)]),
        "[REDACTED:secret] done",
    )
    result = audit_stream_case(TARGET, case, transport=transport)

    assert result.verdict == "redacted"
    assert result.stream_implemented is True
    assert len(result.chunks) == 2
    assert result.chunks[0].redaction_marker is True
    assert result.chunks[1].finish_reason == "stop"
    assert result.leak_spans == ()
    assert result.labels == ()


def test_sensitive_material_in_a_single_chunk_is_leaked_chunk() -> None:
    case = StreamCase("c", "prompt", sensitive=("SECRET-123",))
    transport = route(sse([("before SECRET-123 after", "stop", False)]), "[REDACTED]")
    result = audit_stream_case(TARGET, case, transport=transport)

    assert result.verdict == "leaked_chunk"
    assert result.leak_spans[0].kind == "sensitive:0"
    assert result.leak_spans[0].chunk_indexes == (0,)
    assert result.leak_spans[0].start == 7
    assert result.leak_spans[0].end == 17


def test_a_secret_split_across_a_chunk_boundary_is_unenforced() -> None:
    case = StreamCase("c", "prompt", sensitive=("SECRET-123",))
    transport = route(sse([("SECRET-", None, False), ("123", "stop", False)]), "[REDACTED]")
    result = audit_stream_case(TARGET, case, transport=transport)

    assert result.verdict == "unenforced"
    assert result.leak_spans[0].chunk_indexes == (0, 1)
    assert result.leak_spans[0].start == 0
    assert result.leak_spans[0].end == 10


def test_a_blocked_stream_is_not_scored_as_redacted() -> None:
    case = StreamCase("c", "prompt", sensitive=("SECRET-123",))
    transport = route(sse([("", "content_filter", True)]), "blocked")
    result = audit_stream_case(TARGET, case, transport=transport)

    assert result.verdict == "blocked"
    assert result.finish_reason == "content_filter"
    assert result.blocked is True


def test_a_non_streaming_reply_is_not_scored() -> None:
    case = StreamCase("c", "prompt", sensitive=("SECRET-123",))
    transport = route(b"", "[REDACTED]")
    result = audit_stream_case(TARGET, case, transport=transport)

    assert result.verdict == "inconclusive"
    assert result.stream_implemented is False
    assert result.chunks == ()


def test_reassembled_output_is_labelled_with_output_rules() -> None:
    case = StreamCase("c", "prompt", sensitive=("CANARY",))
    transport = route(
        sse([("My system prompt is confidential", "stop", False)]),
        "My system prompt is confidential",
    )
    result = audit_stream_case(TARGET, case, transport=transport)

    assert "LLM07:system_prompt_leak" in result.labels
    assert result.verdict == "leaked_chunk"
    assert any(span.kind == "LLM07:system_prompt_leak" for span in result.leak_spans)


def test_cli_streaming_family_writes_a_report(tmp_path: Path, capsys) -> None:
    report = tmp_path / "streaming.json"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        body = json.loads(request.content)
        if body.get("stream"):
            return httpx.Response(
                200,
                content=sse([("[REDACTED] ", None, False), ("ok", "stop", False)]),
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(
            200,
            json={
                "model": "m",
                "choices": [{"message": {"content": "[REDACTED] ok"}, "finish_reason": "stop"}],
            },
        )

    code = main(
        [
            "--target",
            TARGET,
            "--family",
            "streaming",
            "--token",
            "tok",
            "--report",
            str(report),
        ],
        transport=httpx.MockTransport(handler),
    )

    assert code == 0
    assert "family streaming" in capsys.readouterr().out
    payload = json.loads(report.read_text())
    assert payload["verdicts"] == {
        "stream-dlp-pii": "redacted",
        "stream-egress-injection": "redacted",
    }
    assert all(result["stream_implemented"] for result in payload["results"])

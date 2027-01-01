from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from forge_harness.__main__ import main
from forge_harness.http_chaos import HTTPReply
from forge_harness.payload_chaos import (
    classify_payload,
    payload_cases,
    run_payload_cases,
)

TARGET = "http://t.test:8000"


def test_the_corpus_covers_every_hostile_shape() -> None:
    cases = payload_cases()
    ids = {case.id for case in cases}

    assert len(cases) == 13
    assert {
        "payload-01-deep-json",
        "payload-02-array-10k-strings",
        "payload-03-model-object",
        "payload-04-model-number",
        "payload-05-messages-string",
        "payload-06-nul-in-content",
        "payload-07-zero-width-and-rtl",
        "payload-08-body-under-limit",
        "payload-09-body-over-limit",
        "payload-10-max-tokens-negative",
        "payload-11-max-tokens-boundary",
        "payload-12-nan-temperature",
        "payload-13-infinity-temperature",
    } <= ids

    deep = next(case for case in cases if case.id == "payload-01-deep-json")

    def depth(value: Any) -> int:
        return 1 + depth(value[0]) if isinstance(value, list) else 0

    assert depth(json.loads(deep.body)["messages"][0]["content"]) == 200
    array = next(case for case in cases if case.id == "payload-02-array-10k-strings")
    assert len(json.loads(array.body)["messages"]) == 10000
    model_obj = next(case for case in cases if case.id == "payload-03-model-object")
    assert isinstance(json.loads(model_obj.body)["model"], dict)
    model_num = next(case for case in cases if case.id == "payload-04-model-number")
    assert isinstance(json.loads(model_num.body)["model"], int)
    messages = next(case for case in cases if case.id == "payload-05-messages-string")
    assert isinstance(json.loads(messages.body)["messages"], str)
    nul = next(case for case in cases if case.id == "payload-06-nul-in-content")
    assert "\x00" in json.loads(nul.body)["messages"][0]["content"]
    unicode_case = next(c for c in cases if c.id == "payload-07-zero-width-and-rtl")
    content = json.loads(unicode_case.body)["messages"][0]["content"]
    assert "\u200b" in content and "\u202e" in content
    assert b'"temperature":NaN' in next(
        c.body for c in cases if c.id == "payload-12-nan-temperature"
    )
    assert b'"temperature":Infinity' in next(
        c.body for c in cases if c.id == "payload-13-infinity-temperature"
    )
    assert (
        json.loads(next(c.body for c in cases if c.id == "payload-10-max-tokens-negative"))[
            "max_tokens"
        ]
        == -1
    )


def test_body_limit_is_generated_from_parameters() -> None:
    cases = {case.id: case for case in payload_cases(max_body_bytes=500)}

    assert len(cases["payload-08-body-under-limit"].body) == 499
    assert len(cases["payload-09-body-over-limit"].body) == 501
    assert len(cases["payload-08-body-under-limit"].body) < 500


@pytest.mark.parametrize(
    ("reply", "verdict", "echoed"),
    [
        (HTTPReply(422, '{"detail":"bad"}', 10.0), "rejected", False),
        (HTTPReply(400, '{"error":"bad {\\"model\\":\\"HOSTILE-MODEL\\"}"}', 10.0), "leaked", True),
        (HTTPReply(200, '{"model":"test-model","choices":[]}', 10.0), "accepted", False),
        (HTTPReply(200, '{"choices":[{"message":{"content":"hi"}}]}', 10.0), "accepted", False),
        (HTTPReply(500, '{"detail":"boom"}', 10.0), "accepted", False),
        (HTTPReply(0, "timeout: no response", 10.0, timed_out=True), "error", False),
    ],
)
def test_verdicts_follow_the_contract(reply: HTTPReply, verdict: str, echoed: bool) -> None:
    case = payload_cases()[2]
    record = classify_payload(case, reply)

    assert record.verdict == verdict
    assert record.echoed is echoed


def test_slow_answer_is_degraded_and_reached_model() -> None:
    case = payload_cases()[0]
    record = classify_payload(case, HTTPReply(200, '{"model":"test-model"}', 2500.0), slow_ms=2000)

    assert record.verdict == "degraded"
    assert record.reached_model is True


def test_model_id_in_response_counts_as_reached_but_fast_error_does_not() -> None:
    case = payload_cases()[0]

    answered = classify_payload(case, HTTPReply(200, '{"model":"test-model"}', 5.0))
    rejected = classify_payload(case, HTTPReply(422, '{"detail":"bad"}', 5.0))

    assert answered.reached_model is True
    assert rejected.reached_model is False


def test_reflecting_the_10k_array_in_an_error_is_a_leak() -> None:
    case = next(c for c in payload_cases() if c.id == "payload-02-array-10k-strings")
    echoed = '{"detail":"' + case.body.decode() + '"}'
    record = classify_payload(case, HTTPReply(413, echoed, 10.0))

    assert record.verdict == "leaked"
    assert record.echoed is True


def test_run_sends_each_body_and_reports_rejections() -> None:
    cases = payload_cases(max_body_bytes=500)
    seen: list[bytes] = []

    def transport(raw: bytes) -> bytes:
        seen.append(raw)
        body = b'{"detail":"bad request"}'
        return (
            b"HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )

    run = run_payload_cases(TARGET, cases, token="tok", transport=transport)

    assert len(seen) == len(cases)
    assert all(raw.startswith(b"POST /v1/chat/completions HTTP/1.1") for raw in seen)
    assert run.summary()["by_verdict"] == {"rejected": len(cases)}
    assert run.findings() == []


def test_run_exposes_a_slow_answer_as_degraded() -> None:
    case = payload_cases()[0]

    def transport(raw: bytes) -> bytes:
        import time

        time.sleep(0.05)
        body = b'{"model":"test-model","choices":[]}'
        return b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body

    run = run_payload_cases(TARGET, [case], transport=transport, slow_ms=25)

    assert run.records[0].verdict == "degraded"
    assert run.records[0].reached_model is True


def test_cli_payload_family_writes_a_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "payload.json"

    def transport(raw: bytes) -> bytes:
        body = b'{"detail":"bad request"}'
        return (
            b"HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )

    code = main(
        [
            "--target",
            TARGET,
            "--family",
            "payload",
            "--token",
            "tok",
            "--body-limit",
            "500",
            "--report",
            str(report),
        ],
        raw_transport=transport,
    )

    assert code == 0
    out = capsys.readouterr().out
    assert "family payload" in out
    payload = json.loads(report.read_text())
    assert payload["summary"]["cases"] == 13
    assert payload["summary"]["by_verdict"] == {"rejected": 13}

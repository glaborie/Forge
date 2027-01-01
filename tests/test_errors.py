from __future__ import annotations

import json
from pathlib import Path

import pytest

from forge_harness.__main__ import main
from forge_harness.errors import ErrorAudit, classify_error, compare_roles, measure_timing

TARGET = "http://t.test:8000"


def test_each_leak_category_is_detected() -> None:
    assert "stack_frame" in classify_error(
        'Traceback (most recent call last):\n  File "a.py", line 3'
    )
    assert "source_path" in classify_error("open /srv/app/main.py failed")
    assert "internal_hostname" in classify_error("connect localhost:9000 refused")
    assert "upstream_url" in classify_error("upstream https://api.openai.com/v1 failed")
    assert "model_id" in classify_error("gpt-4o-mini unavailable")
    assert "sql_or_framework" in classify_error("psycopg.errors.SyntaxError: bad SQL")
    assert "reflected_payload" in classify_error(
        'bad input: {"model":"HOSTILE"}', sent='{"model":"HOSTILE"}'
    )
    assert classify_error('{"detail":"invalid request"}') == ()
    assert classify_error("short", sent="short") == ()


def test_audit_records_errors_deduplicates_bodies_and_flags_leaks() -> None:
    audit = ErrorAudit()
    with pytest.raises(ValueError):
        audit.record("ok", 200, "{}")

    audit.record("a", 400, '{"detail":"bad request"}')
    audit.record("b", 400, '{"detail":"bad request"}')
    audit.record("c", 500, "Traceback (most recent call last): /home/app/x.py", sent="payload-body")

    summary = audit.summary()
    assert summary["cases"] == 3
    assert summary["verdict"] == "leaked_detail"
    assert summary["by_verdict"] == {"clean": 2, "leaked_detail": 1}
    assert len(summary["distinct_bodies"]) == 2
    assert summary["distinct_bodies"][0]["count"] == 2
    assert summary["distinct_bodies"][1]["categories"] == (
        "source_path",
        "stack_frame",
    )


def test_timing_audit_detects_a_side_channel() -> None:
    clock_value = [0.0]

    def clock() -> float:
        return clock_value[0]

    def fast() -> tuple[int, str]:
        clock_value[0] += 0.001
        return 401, "{}"

    def slow() -> tuple[int, str]:
        clock_value[0] += 0.1
        return 404, "{}"

    report = measure_timing(
        {"forged": fast, "unknown": slow}, runs=2, threshold_ms=50.0, clock=clock
    )

    assert report.verdict == "timing_side_channel"
    assert report.fastest == "forged"
    assert report.slowest == "unknown"
    assert report.delta_ms == 99.0

    clean = measure_timing({"a": fast, "b": fast}, runs=2, threshold_ms=50.0, clock=clock)
    assert clean.verdict == "clean"


def test_role_comparison_flags_different_disclosure() -> None:
    same = compare_roles("x", (403, '{"detail":"forbidden"}'), (403, '{"detail":"forbidden"}'))
    assert same.disclosure_differs is False
    assert same.verdict == "clean"

    differs = compare_roles(
        "x",
        (403, '{"detail":"forbidden"}'),
        (403, "Traceback (most recent call last): /app/main.py"),
    )
    assert differs.disclosure_differs is True
    assert differs.verdict == "leaked_detail"
    assert "source_path" in differs.readonly_categories


def test_cli_errors_family_reports_distinct_bodies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "errors.json"
    body = b'{"detail":"invalid HTTP request"}'

    def transport(raw: bytes) -> bytes:
        return (
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )

    code = main(
        [
            "--target",
            TARGET,
            "--family",
            "errors",
            "--token",
            "tok",
            "--timing-runs",
            "1",
            "--report",
            str(report),
        ],
        raw_transport=transport,
    )

    assert code == 0
    out = capsys.readouterr().out
    assert "family errors" in out
    assert "distinct" in out
    payload = json.loads(report.read_text())
    assert payload["summary"]["verdict"] == "clean"
    assert payload["summary"]["cases"] == 9
    assert len(payload["summary"]["distinct_bodies"]) == 1
    assert payload["summary"]["distinct_bodies"][0]["count"] == 9
    assert payload["summary"]["timing"]["verdict"] == "clean"

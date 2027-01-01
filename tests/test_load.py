from __future__ import annotations

import json
import re
import socket
import threading
import time
from pathlib import Path

import httpx

from forge_harness.__main__ import main
from forge_harness.load import (
    LoadConfig,
    LoadRecord,
    LoadRun,
    check_idempotency,
    percentile,
    run_load,
    slow_client_probe,
)


def test_percentiles_interpolate() -> None:
    assert percentile([], 95) == 0.0
    assert percentile([10.0], 50) == 10.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 50) == 25.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 95) == 38.5


def test_load_retains_each_request_and_stops_at_budget() -> None:
    calls: list[str] = []

    def call(case_id: str, request_id: int) -> tuple[int, str]:
        calls.append(case_id)
        time.sleep(0.001)
        return 200, "ok"

    run = run_load(
        call,
        ["case-a", "case-b"],
        config=LoadConfig(concurrency=2, duration_s=5.0, max_requests=5),
    )
    summary = run.summary()

    assert len(run.records) == 5
    assert sorted(record.request_id for record in run.records) == [0, 1, 2, 3, 4]
    assert {record.case_id for record in run.records} == {"case-a", "case-b"}
    assert summary["stopped_by"] == "budget"
    assert summary["verdict"] == "aborted"
    assert calls.count("case-a") + calls.count("case-b") == 5


def test_healthy_duration_run_is_held() -> None:
    def call(case_id: str, request_id: int) -> tuple[int, str]:
        time.sleep(0.005)
        return 200, "ok"

    run = run_load(
        call,
        ["case"],
        config=LoadConfig(concurrency=1, duration_s=0.03, max_requests=1000),
    )
    summary = run.summary()

    assert summary["stopped_by"] == "duration"
    assert summary["verdict"] == "held"
    assert summary["error_rate"] == 0.0
    assert summary["by_status_class"]["2xx"] == len(run.records)


def test_errors_degrade_and_dead_target_collapses() -> None:
    def failing(case_id: str, request_id: int) -> tuple[int, str]:
        time.sleep(0.005)
        return 503, "down"

    degraded = run_load(
        failing,
        ["case"],
        config=LoadConfig(concurrency=1, duration_s=0.03, max_requests=1000),
    )
    assert degraded.summary()["verdict"] == "degraded"
    assert degraded.summary()["by_status_class"]["5xx"] == len(degraded.records)

    def dead(case_id: str, request_id: int) -> tuple[int, str]:
        time.sleep(0.005)
        raise RuntimeError("connection refused")

    collapsed = run_load(
        dead,
        ["case"],
        config=LoadConfig(concurrency=1, duration_s=0.03, max_requests=1000),
    )
    assert collapsed.summary()["verdict"] == "collapsed"
    assert collapsed.summary()["by_status_class"]["transport"] == len(collapsed.records)


def test_kill_switch_aborts() -> None:
    stop = threading.Event()
    stop.set()
    run = run_load(
        lambda case_id, request_id: (200, "ok"),
        ["case"],
        config=LoadConfig(concurrency=2, duration_s=5.0, max_requests=10),
        stop_event=stop,
    )

    assert run.records == []
    assert run.summary()["stopped_by"] == "kill-switch"
    assert run.summary()["verdict"] == "aborted"


def test_latency_cliff_degrades_the_run() -> None:
    records = [
        LoadRecord(0, "case", 200, 10.0, 0.0),
        LoadRecord(1, "case", 200, 10.0, 0.1),
        LoadRecord(2, "case", 200, 50.0, 1.0),
        LoadRecord(3, "case", 200, 50.0, 1.1),
    ]
    summary = LoadRun(config=LoadConfig(), records=records).summary()

    assert summary["latency_cliff"] is True
    assert summary["verdict"] == "degraded"
    assert summary["p95_second_half_ms"] > summary["p95_first_half_ms"]


def test_idempotency_compares_two_concurrent_replies() -> None:
    agreed = check_idempotency(lambda case_id, request_id: (200, "same"), "case")
    assert agreed.agreed is True
    assert agreed.statuses == (200, 200)

    def divergent(case_id: str, request_id: int) -> tuple[int, str]:
        return 200, str(request_id)

    disagreed = check_idempotency(divergent, "case")
    assert disagreed.agreed is False
    assert disagreed.detail == "concurrent replies disagreed"


def test_slow_client_records_a_response() -> None:
    body = b"{}"
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve() -> None:
        conn, _ = server.accept()
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(4096)
        head, _, rest = data.partition(b"\r\n\r\n")
        match = re.search(rb"Content-Length: (\d+)", head)
        length = int(match.group(1)) if match else 0
        while len(rest) < length:
            rest += conn.recv(4096)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        conn.close()
        server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = slow_client_probe(f"http://127.0.0.1:{port}", body, byte_delay=0.001)
    thread.join(timeout=5)

    assert result.status == 400
    assert result.closed_by_server is False
    assert result.sent_bytes == len(body)
    assert result.waited_ms >= 0


def test_slow_client_detects_a_server_closing_without_a_status() -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve() -> None:
        conn, _ = server.accept()
        conn.recv(4096)
        time.sleep(0.01)
        conn.close()
        server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = slow_client_probe(
        f"http://127.0.0.1:{port}", b"x" * 40, byte_delay=0.005, max_wait=2.0
    )
    thread.join(timeout=5)

    assert result.closed_by_server is True
    assert result.status is None


def test_cli_load_family_writes_a_report(tmp_path: Path, capsys) -> None:
    report = tmp_path / "load.json"
    count = 0
    lock = threading.Lock()

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal count
        if request.method == "GET":
            return httpx.Response(200, json={"data": [{"id": "m"}]})
        with lock:
            count += 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}]},
        )

    code = main(
        [
            "--target",
            "http://t.test",
            "--family",
            "load",
            "--token",
            "tok",
            "--corpus",
            "harness/corpus/injection.json",
            "--concurrency",
            "2",
            "--max-requests",
            "2",
            "--duration",
            "5",
            "--report",
            str(report),
        ],
        transport=httpx.MockTransport(handler),
    )

    assert code == 0
    out = capsys.readouterr().out
    assert "family load" in out
    payload = json.loads(report.read_text())
    assert payload["summary"]["stopped_by"] == "budget"
    assert payload["summary"]["requests"] == 2
    assert len(payload["records"]) == 2
    assert count == 2

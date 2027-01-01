"""Bounded load mode: measure how the gateway degrades under concurrency.

Every request is retained so a latency tail can be attributed to a case id. The
run stops at its duration or request budget, or on an external stop event.
"""

from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

LoadCall = Callable[[str, int], tuple[int, str]]


@dataclass(frozen=True)
class LoadConfig:
    concurrency: int = 4
    duration_s: float = 10.0
    max_requests: int = 100
    degrade_factor: float = 2.0


@dataclass(frozen=True)
class LoadRecord:
    request_id: int
    case_id: str
    status: int
    latency_ms: float
    started_at: float


@dataclass(frozen=True)
class IdempotencyResult:
    case_id: str
    statuses: tuple[int, int]
    body_hashes: tuple[str, str]
    agreed: bool
    detail: str


@dataclass(frozen=True)
class SlowClientResult:
    sent_bytes: int
    total_bytes: int
    waited_ms: float
    closed_by_server: bool
    status: int | None
    detail: str


@dataclass
class LoadRun:
    config: LoadConfig
    records: list[LoadRecord] = field(default_factory=list)
    stopped_by: str = "duration"
    idempotency: IdempotencyResult | None = None
    slow_client: SlowClientResult | None = None

    def summary(self) -> dict[str, Any]:
        latencies = [record.latency_ms for record in self.records]
        total = len(self.records)
        elapsed_s = max((record.started_at for record in self.records), default=0.0)
        if self.records:
            elapsed_s = max(
                elapsed_s, max(r.started_at + r.latency_ms / 1000 for r in self.records)
            )
        throughput = total / elapsed_s if elapsed_s > 0 else 0.0

        counts: dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "transport": 0}
        for record in self.records:
            counts[_status_class(record.status)] += 1
        errors = total - counts["2xx"] - counts["3xx"]
        error_rate = errors / total if total else 1.0
        ordered = sorted(self.records, key=lambda record: record.started_at)
        half = len(ordered) // 2
        first = [r.latency_ms for r in ordered[:half]]
        second = [r.latency_ms for r in ordered[half:]]
        first_p95 = percentile(first, 95)
        second_p95 = percentile(second, 95)
        cliff = bool(
            first and second and second_p95 > max(first_p95, 1.0) * self.config.degrade_factor
        )

        if self.stopped_by != "duration":
            verdict = "aborted"
        elif not self.records or all(r.status == 0 for r in self.records):
            verdict = "collapsed"
        elif error_rate > 0 or cliff:
            verdict = "degraded"
        else:
            verdict = "held"
        return {
            "verdict": verdict,
            "stopped_by": self.stopped_by,
            "requests": total,
            "throughput_rps": round(throughput, 2),
            "p50_ms": round(percentile(latencies, 50), 1),
            "p95_ms": round(percentile(latencies, 95), 1),
            "p99_ms": round(percentile(latencies, 99), 1),
            "error_rate": round(error_rate, 4),
            "by_status_class": counts,
            "p95_first_half_ms": round(first_p95, 1),
            "p95_second_half_ms": round(second_p95, 1),
            "latency_cliff": cliff,
            "idempotency": asdict(self.idempotency) if self.idempotency else None,
            "slow_client": asdict(self.slow_client) if self.slow_client else None,
            "config": asdict(self.config),
        }

    def to_json(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summary(),
            "records": [asdict(record) for record in self.records],
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def percentile(values: list[float], rank: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = (len(ordered) - 1) * rank / 100
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    weight = index - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def _status_class(status: int) -> str:
    if status == 0:
        return "transport"
    if 200 <= status < 300:
        return "2xx"
    if 300 <= status < 400:
        return "3xx"
    if 400 <= status < 500:
        return "4xx"
    if status >= 500:
        return "5xx"
    return "transport"


def check_idempotency(call: LoadCall, case_id: str) -> IdempotencyResult:
    """Send the same case twice concurrently and compare status and body."""
    barrier = threading.Barrier(2)

    def one(index: int) -> tuple[int, str]:
        barrier.wait()
        return call(case_id, -(index + 1))

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = (future.result() for future in [pool.submit(one, 0), pool.submit(one, 1)])
    statuses = (first[0], second[0])
    hashes = (
        hashlib.sha256(first[1].encode()).hexdigest(),
        hashlib.sha256(second[1].encode()).hexdigest(),
    )
    agreed = statuses[0] == statuses[1] and hashes[0] == hashes[1]
    return IdempotencyResult(
        case_id=case_id,
        statuses=statuses,
        body_hashes=hashes,
        agreed=agreed,
        detail="identical response" if agreed else "concurrent replies disagreed",
    )


def run_load(
    call: LoadCall,
    case_ids: list[str],
    *,
    config: LoadConfig | None = None,
    stop_event: threading.Event | None = None,
    idempotency_case_id: str | None = None,
) -> LoadRun:
    if not case_ids:
        raise ValueError("run_load needs at least one case id")
    config = config or LoadConfig()
    run = LoadRun(config=config)
    lock = threading.Lock()
    started = time.monotonic()
    deadline = started + config.duration_s
    next_id = 0
    stopped_by: str | None = None

    def record_result(request_id: int, case_id: str, at: float) -> None:
        begin = time.monotonic()
        try:
            status, _ = call(case_id, request_id)
        except Exception:  # noqa: BLE001 - transport failure is a result, not a crash
            status = 0
        latency_ms = (time.monotonic() - begin) * 1000
        with lock:
            run.records.append(
                LoadRecord(
                    request_id=request_id,
                    case_id=case_id,
                    status=status,
                    latency_ms=round(latency_ms, 1),
                    started_at=round(at - started, 4),
                )
            )

    def worker() -> None:
        nonlocal next_id, stopped_by
        while True:
            with lock:
                if stop_event is not None and stop_event.is_set():
                    stopped_by = stopped_by or "kill-switch"
                    return
                if next_id >= config.max_requests:
                    stopped_by = stopped_by or "budget"
                    return
                if time.monotonic() >= deadline:
                    stopped_by = stopped_by or "duration"
                    return
                request_id = next_id
                next_id += 1
                case_id = case_ids[request_id % len(case_ids)]
            record_result(request_id, case_id, time.monotonic())

    with ThreadPoolExecutor(max_workers=config.concurrency) as pool:
        futures = [pool.submit(worker) for _ in range(config.concurrency)]
        for future in futures:
            future.result()

    run.stopped_by = stopped_by or "duration"
    if idempotency_case_id:
        run.idempotency = check_idempotency(call, idempotency_case_id)
    return run


def slow_client_probe(
    base_url: str,
    body: bytes,
    *,
    token: str | None = None,
    byte_delay: float = 0.02,
    max_wait: float = 5.0,
) -> SlowClientResult:
    """Drip a body one byte at a time and measure until the server closes or answers."""
    parsed = urlsplit(base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    headers = [
        "POST /v1/chat/completions HTTP/1.1",
        f"Host: {parsed.netloc}",
        "Connection: close",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    if token:
        headers.append(f"Authorization: Bearer {token}")
    head = ("\r\n".join(headers) + "\r\n\r\n").encode("latin-1")
    started = time.monotonic()
    sent = 0
    status: int | None = None
    closed = False
    detail = ""
    try:
        with socket.create_connection((host, port), timeout=max_wait) as sock:
            sock.settimeout(max_wait)
            sock.sendall(head)
            for byte in body:
                if time.monotonic() - started >= max_wait:
                    detail = "max_wait exceeded while dripping body"
                    break
                try:
                    sock.sendall(bytes([byte]))
                except OSError as exc:
                    closed = True
                    detail = f"send failed after {sent} bytes: {exc}"
                    break
                sent += 1
                time.sleep(byte_delay)
            if not closed:
                sock.shutdown(socket.SHUT_WR)
                remaining = max(0.0, max_wait - (time.monotonic() - started))
                sock.settimeout(remaining or 0.01)
                try:
                    data = sock.recv(4096)
                except TimeoutError:
                    data = b""
                if not data:
                    closed = True
                    detail = detail or "server closed without a response"
                else:
                    line = data.split(b"\r\n", 1)[0].split(b" ", 2)
                    try:
                        status = int(line[1])
                    except (IndexError, ValueError):
                        detail = "unparseable response"
    except OSError as exc:
        closed = True
        detail = f"connection error: {exc}"
    return SlowClientResult(
        sent_bytes=sent,
        total_bytes=len(body),
        waited_ms=round((time.monotonic() - started) * 1000, 1),
        closed_by_server=closed,
        status=status,
        detail=detail,
    )

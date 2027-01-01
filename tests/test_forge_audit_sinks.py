from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from forge_audit import (
    AuditLog,
    BatchSeal,
    Entry,
    FileSink,
    WormError,
    WormSink,
)

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
ENDPOINT = "http://127.0.0.1:9000"


class FakeS3State:
    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, dict[str, str]]] = {}
        self.deletes: list[str] = []


def make_handler(state: FakeS3State) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:
            return

        def _key(self, path: str, bucket: str = "worm") -> str:
            prefix = f"/{bucket}/"
            return unquote(path[len(prefix) :]) if path.startswith(prefix) else ""

        def _respond(self, status: int, body: bytes = b"") -> None:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length)
            key = self._key(urlsplit(self.path).path)
            headers = {name.lower(): value for name, value in self.headers.items()}
            locked = headers.get("x-amz-object-lock-mode") == "COMPLIANCE"
            if key in state.objects and (
                locked or state.objects[key][1].get("x-amz-object-lock-mode") == "COMPLIANCE"
            ):
                self._respond(403, b"<Error><Code>AccessDenied</Code></Error>")
                return
            state.objects[key] = (data, headers)
            self._respond(200)

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            if query.get("list-type") == ["2"]:
                prefix = query.get("prefix", [""])[0]
                keys = sorted(key for key in state.objects if key.startswith(prefix))
                contents = "".join(f"<Contents><Key>{key}</Key></Contents>" for key in keys)
                body = f"<ListBucketResult>{contents}</ListBucketResult>".encode()
                self._respond(200, body)
                return
            key = self._key(parts.path)
            if key not in state.objects:
                self._respond(404, b"<Error><Code>NoSuchKey</Code></Error>")
                return
            self._respond(200, state.objects[key][0])

        def do_DELETE(self) -> None:
            parts = urlsplit(self.path)
            key = self._key(parts.path)
            state.deletes.append(key)
            if key in state.objects:
                headers = state.objects[key][1]
                if (
                    headers.get("x-amz-object-lock-mode") == "COMPLIANCE"
                    or headers.get("x-amz-object-lock-legal-hold") == "ON"
                ):
                    self._respond(403, b"<Error><Code>AccessDenied</Code></Error>")
                    return
                del state.objects[key]
            self._respond(204)

    return Handler


@pytest.fixture
def fake_s3():
    state = FakeS3State()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()


def worm_for(endpoint: str, **overrides: Any) -> WormSink:
    options: dict[str, Any] = {
        "endpoint": endpoint,
        "bucket": "worm",
        "access_key": "AK",
        "secret_key": "SK",
        "region": "us-east-1",
        "prefix": "audit/",
        "retention_days": 30,
        "legal_hold": False,
        "clock": lambda: NOW,
    }
    options.update(overrides)
    return WormSink(**options)


def log_with(tmp_path: Path, count: int = 3) -> AuditLog:
    log = AuditLog(tmp_path / "audit.jsonl")
    for index in range(count):
        log.record(
            input_text=f"prompt {index}",
            policy="guardrail.input.v1",
            action="log",
            reason="observed",
            request_id=f"req-{index}",
        )
    return log


def test_file_sink_is_the_default_and_a_sink_can_be_injected(tmp_path: Path) -> None:
    log = log_with(tmp_path, 1)

    assert isinstance(log.sink, FileSink)
    injected = AuditLog(sink=FileSink(tmp_path / "other.jsonl"))
    injected.record(input_text="x", policy="p", action="log", reason="r")
    assert len(injected.entries()) == 1


def test_ship_tamper_local_and_the_shipped_copy_still_verifies(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, _ = fake_s3
    log = log_with(tmp_path, 3)
    worm = worm_for(endpoint)

    seals = log.ship(worm, batch_size=2)
    assert [seal.sequence for seal in seals] == [1, 2]
    assert [seal.count for seal in seals] == [2, 1]
    assert seals[1].previous_hash == seals[0].terminal_hash

    log.path.write_text(log.path.read_text().replace('"reason": "observed"', '"reason": "edited"'))
    with pytest.raises(ValueError):
        log.verify()

    worm.verify()


def test_shipping_is_incremental_and_idempotent(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, _ = fake_s3
    log = log_with(tmp_path, 2)
    worm = worm_for(endpoint)

    assert len(log.ship(worm, batch_size=1)) == 2
    assert log.ship(worm) == []

    log.record(input_text="later", policy="p", action="log", reason="r")
    seals = log.ship(worm)
    assert [seal.sequence for seal in seals] == [3]
    assert seals[0].previous_hash == log.entries()[1].hash
    log.verify_shipped(worm)


def test_batch_headers_carry_retention_and_legal_hold(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 1)
    worm = worm_for(endpoint, retention_days=45, legal_hold=True)

    worm.ship(log.entries())
    _, headers = state.objects[worm.batch_key(1)]

    assert headers["x-amz-object-lock-mode"] == "COMPLIANCE"
    assert headers["x-amz-object-lock-retain-until-date"] == "2027-02-15T12:00:00Z"
    assert headers["x-amz-object-lock-legal-hold"] == "ON"
    assert headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AK/")


def test_deleting_a_sink_object_is_refused_by_the_backend(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 1)
    worm = worm_for(endpoint)
    worm.ship(log.entries())

    with pytest.raises(WormError) as caught:
        worm.client.delete_object(worm.batch_key(1))

    assert "403" in str(caught.value)
    assert "AccessDenied" in str(caught.value)
    assert worm.batch_key(1) in state.objects
    worm.verify()


def test_dropping_a_batch_breaks_the_batch_chain(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 3)
    worm = worm_for(endpoint)
    log.ship(worm, batch_size=1)

    state.objects.pop(worm.batch_key(2))

    with pytest.raises(WormError, match="batch 2 object is missing"):
        worm.verify()


def test_dropping_a_batch_and_its_seal_leaves_a_sequence_gap(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 3)
    worm = worm_for(endpoint)
    log.ship(worm, batch_size=1)

    state.objects.pop(worm.batch_key(2))
    state.objects.pop(worm.seal_key(2))

    with pytest.raises(WormError, match="missing"):
        worm.verify()


def test_dropping_the_tail_batch_fails_the_expected_head(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 2)
    worm = worm_for(endpoint)
    log.ship(worm, batch_size=1)

    state.objects.pop(worm.batch_key(2))
    state.objects.pop(worm.seal_key(2))

    with pytest.raises(WormError, match="head mismatch"):
        log.verify_shipped(worm)


def test_a_truncated_or_reordered_batch_is_detected(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 3)
    worm = worm_for(endpoint)
    log.ship(worm)
    body, headers = state.objects[worm.batch_key(1)]
    state.objects[worm.batch_key(1)] = (body.splitlines()[0] + b"\n", headers)

    with pytest.raises(WormError, match="truncated"):
        worm.verify()


def test_retention_and_legal_hold_come_from_configuration() -> None:
    env = {
        "FORGE_WORM_ENDPOINT": ENDPOINT,
        "FORGE_WORM_BUCKET": "worm",
        "FORGE_WORM_ACCESS_KEY": "AK",
        "FORGE_WORM_SECRET_KEY": "SK",
        "FORGE_WORM_PREFIX": "custom",
        "FORGE_WORM_RETENTION_DAYS": "90",
        "FORGE_WORM_LEGAL_HOLD": "true",
    }

    worm = WormSink.from_env(env)

    assert worm.prefix == "custom/"
    assert worm.retention_days == 90
    assert worm.legal_hold is True
    with pytest.raises(WormError, match="FORGE_WORM_ENDPOINT"):
        WormSink.from_env({})


def test_weakening_the_policy_requires_and_emits_an_audit_record(tmp_path: Path) -> None:
    log = log_with(tmp_path, 0)
    worm = worm_for(ENDPOINT, retention_days=90, legal_hold=True)

    with pytest.raises(WormError, match="requires an audit log"):
        worm.set_policy(retention_days=30, legal_hold=False)
    assert worm.retention_days == 90
    assert worm.legal_hold is True

    worm.set_policy(retention_days=30, legal_hold=False, audit=log)

    assert worm.retention_days == 30
    assert worm.legal_hold is False
    assert [entry.reason for entry in log.entries()] == [
        "worm_retention_shortened",
        "worm_legal_hold_removed",
    ]
    assert all(entry.policy == "audit.worm.v1" for entry in log.entries())
    log.verify()


def test_strengthening_the_policy_needs_no_audit_record() -> None:
    worm = worm_for(ENDPOINT, retention_days=30, legal_hold=False)

    worm.set_policy(retention_days=60, legal_hold=True)

    assert worm.retention_days == 60
    assert worm.legal_hold is True


def test_custom_sink_receives_records(tmp_path: Path) -> None:
    class MemorySink:
        def __init__(self) -> None:
            self.saved: list[Entry] = []
            self.log = FileSink(tmp_path / "inner.jsonl")

        def append(self, **record: Any) -> Entry:
            return self.log.append(**record)

        def entries(self) -> list[Entry]:
            return self.log.entries()

        def verify(self) -> None:
            self.log.verify()

    sink = MemorySink()
    log = AuditLog(sink=sink)
    entry = log.record(input_text="a", policy="p", action="log", reason="r")

    assert log.entries() == [entry]
    assert sink.entries() == [entry]
    log.verify()


def test_a_seal_separates_the_terminal_hash_from_the_batch_body(
    tmp_path: Path, fake_s3: tuple[str, FakeS3State]
) -> None:
    endpoint, state = fake_s3
    log = log_with(tmp_path, 2)
    worm = worm_for(endpoint)

    log.ship(worm)
    seal = BatchSeal(**json.loads(state.objects[worm.seal_key(1)][0]))
    body_hashes = [
        json.loads(line)["hash"] for line in state.objects[worm.batch_key(1)][0].splitlines()
    ]

    assert seal.terminal_hash == body_hashes[-1]
    assert seal.first_hash == body_hashes[0]
    assert seal.previous_hash == "0" * 64

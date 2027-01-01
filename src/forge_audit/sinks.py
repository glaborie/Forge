"""Storage sinks for the audit log.

`FileSink` is the local append-only JSONL log that `AuditLog` uses by default.
`WormSink` ships sealed batches to S3-compatible storage with Object Lock in
compliance mode, so the shipped copy cannot be rewritten or deleted before its
retention date. A batch's terminal hash is sealed in a separate immutable object,
which makes a missing, truncated or reordered batch detectable across batches.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib import error, parse, request

from . import GENESIS, Entry, _digest


class WormError(RuntimeError):
    """The WORM sink could not ship or verify a batch."""


class Sink(Protocol):
    """Storage interface for audit records."""

    def append(self, **record: Any) -> Entry: ...
    def entries(self) -> list[Entry]: ...
    def verify(self) -> None: ...


@dataclass(frozen=True)
class BatchSeal:
    """Out-of-band seal for one shipped batch."""

    sequence: int
    count: int
    first_hash: str
    terminal_hash: str
    previous_hash: str
    shipped_at: str
    retention_days: int
    legal_hold: bool


class FileSink:
    """Append-only local JSONL log with a hash chain and head anchor."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self.head_path = Path(str(self.path) + ".head")
        self._lock = threading.Lock()

    def append(
        self,
        *,
        input_text: str,
        policy: str,
        action: str,
        reason: str,
        request_id: str | None = None,
        tenant_id: str | None = None,
        timestamp: str | None = None,
    ) -> Entry:
        """Append one decision. `input_text` is hashed, never stored."""
        import fcntl

        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                prev = self._last_hash()
                entry = Entry(
                    timestamp=timestamp or datetime.now(UTC).isoformat(timespec="milliseconds"),
                    input_hash=hashlib.sha256(input_text.encode()).hexdigest(),
                    policy=policy,
                    action=action,
                    reason=reason,
                    request_id=request_id,
                    tenant_id=tenant_id,
                    prev=prev,
                    hash="",
                )
                entry = Entry(**{**asdict(entry), "hash": _digest(asdict(entry))})
                handle.write(json.dumps(asdict(entry), sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
                self._write_head(entry.hash)
                return entry
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _write_head(self, head: str) -> None:
        temporary = self.head_path.with_name(self.head_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(head + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.head_path)

    def _read_head(self) -> str | None:
        if not self.head_path.exists():
            return None
        value = self.head_path.read_text(encoding="utf-8").strip()
        return value or None

    def entries(self) -> list[Entry]:
        return [
            Entry.from_dict(json.loads(line))
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def verify(self) -> None:
        """Raise ValueError if the chain is broken, altered or truncated."""
        entries = self.entries()
        prev = GENESIS
        for number, entry in enumerate(entries, start=1):
            if entry.prev != prev:
                raise ValueError(
                    f"record {number}: broken chain, prev={entry.prev!r} expected {prev!r}"
                )
            payload = {**asdict(entry), "hash": ""}
            if _digest(payload) != entry.hash:
                raise ValueError(f"record {number}: hash mismatch, the record was modified")
            prev = entry.hash
        head = self._read_head()
        if prev != GENESIS and head is None:
            raise ValueError("missing head anchor; cannot detect removal of trailing records")
        if head is not None and prev != head:
            raise ValueError(
                f"head mismatch: chain ends at {prev!r}, anchor is {head!r}; records were removed"
            )

    def _last_hash(self) -> str:
        if not self.path.stat().st_size:
            return GENESIS
        with self.path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            position = handle.tell()
            chunk = min(4096, position)
            handle.seek(position - chunk)
            last = handle.read().decode("utf-8").strip().splitlines()[-1]
        return json.loads(last)["hash"]


def _sign(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


class S3Client:
    """Minimal path-style S3 client with SigV4, stdlib only."""

    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
        clock: Callable[[], datetime] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.clock = clock or (lambda: datetime.now(UTC))
        self.timeout = timeout

    def _request(
        self,
        method: str,
        key: str | None = None,
        *,
        data: bytes | None = None,
        query: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> bytes:
        now = self.clock().astimezone(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date = now.strftime("%Y%m%d")
        parsed = parse.urlsplit(self.endpoint)
        base = parsed.path.rstrip("/")
        path = f"{base}/{parse.quote(self.bucket, safe='-_.~')}"
        if key is not None:
            path += "/" + parse.quote(key, safe="-_.~/")
        host = parsed.netloc
        payload_hash = hashlib.sha256(data or b"").hexdigest()
        signed = {
            "host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        for name, value in (headers or {}).items():
            signed[name.lower()] = value
        canonical_query = "&".join(
            f"{parse.quote(name, safe='-_.~')}={parse.quote(value, safe='-_.~')}"
            for name, value in sorted((query or {}).items())
        )
        canonical_headers = "".join(f"{name}:{signed[name].strip()}\n" for name in sorted(signed))
        signed_headers = ";".join(sorted(signed))
        canonical_request = (
            f"{method}\n{path}\n{canonical_query}\n"
            f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
        )
        scope = f"{date}/{self.region}/s3/aws4_request"
        request_digest = hashlib.sha256(canonical_request.encode()).hexdigest()
        string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{request_digest}"
        signing_key = _sign(
            _sign(_sign(_sign(("AWS4" + self.secret_key).encode(), date), self.region), "s3"),
            "aws4_request",
        )
        signature = hmac.new(signing_key, string_to_sign.encode(), hashlib.sha256).hexdigest()
        signed["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        url = f"{parsed.scheme}://{host}{path}"
        if canonical_query:
            url += "?" + canonical_query
        req = request.Request(url, data=data, method=method, headers=dict(signed))
        try:
            with request.urlopen(req, timeout=self.timeout) as response:
                return response.read()
        except error.HTTPError as exc:
            body = exc.read()[:300].decode("utf-8", "replace")
            raise WormError(f"S3 {method} {key or ''}: {exc.code} {exc.reason}: {body}") from exc
        except error.URLError as exc:
            raise WormError(f"S3 {method} {key or ''}: {exc.reason}") from exc

    def put_object(self, key: str, data: bytes, headers: Mapping[str, str] | None = None) -> None:
        self._request("PUT", key, data=data, headers=headers)

    def get_object(self, key: str) -> bytes:
        return self._request("GET", key)

    def delete_object(self, key: str) -> None:
        self._request("DELETE", key)

    def list_keys(self, prefix: str) -> list[str]:
        keys: list[str] = []
        token: str | None = None
        while True:
            query = {"list-type": "2", "prefix": prefix}
            if token:
                query["continuation-token"] = token
            body = self._request("GET", query=query)
            root = ET.fromstring(body)
            for element in root.iter():
                if element.tag.rsplit("}", 1)[-1] == "Contents":
                    for child in element:
                        if child.tag.rsplit("}", 1)[-1] == "Key" and child.text:
                            keys.append(child.text)
            token = next(
                (
                    element.text
                    for element in root.iter()
                    if element.tag.rsplit("}", 1)[-1] == "NextContinuationToken"
                ),
                None,
            )
            if not token:
                return keys


class WormSink:
    """Ship sealed audit batches to S3 Object Lock (compliance mode) storage."""

    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
        prefix: str = "audit/",
        retention_days: int = 30,
        legal_hold: bool = False,
        clock: Callable[[], datetime] | None = None,
        timeout: float = 10.0,
    ) -> None:
        if retention_days < 1:
            raise WormError("retention_days must be at least 1")
        self.endpoint = endpoint
        self.bucket = bucket
        self.prefix = prefix if prefix.endswith("/") else prefix + "/"
        self.retention_days = retention_days
        self.legal_hold = legal_hold
        self.clock = clock or (lambda: datetime.now(UTC))
        self.client = S3Client(
            endpoint=endpoint,
            bucket=bucket,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            clock=self.clock,
            timeout=timeout,
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> WormSink:
        values = os.environ if env is None else env
        required = [
            "FORGE_WORM_ENDPOINT",
            "FORGE_WORM_BUCKET",
            "FORGE_WORM_ACCESS_KEY",
            "FORGE_WORM_SECRET_KEY",
        ]
        missing = [name for name in required if not values.get(name)]
        if missing:
            raise WormError(f"missing WORM configuration: {', '.join(missing)}")
        return cls(
            endpoint=values["FORGE_WORM_ENDPOINT"],
            bucket=values["FORGE_WORM_BUCKET"],
            access_key=values["FORGE_WORM_ACCESS_KEY"],
            secret_key=values["FORGE_WORM_SECRET_KEY"],
            region=values.get("FORGE_WORM_REGION", "us-east-1"),
            prefix=values.get("FORGE_WORM_PREFIX", "audit/"),
            retention_days=int(values.get("FORGE_WORM_RETENTION_DAYS", "30")),
            legal_hold=values.get("FORGE_WORM_LEGAL_HOLD", "").lower()
            in ("1", "true", "yes", "on"),
        )

    def batch_key(self, sequence: int) -> str:
        return f"{self.prefix}batches/{sequence:08d}.jsonl"

    def seal_key(self, sequence: int) -> str:
        return f"{self.prefix}seals/{sequence:08d}.json"

    def _list_seals(self) -> list[BatchSeal]:
        seals = []
        for key in sorted(self.client.list_keys(f"{self.prefix}seals/")):
            data = json.loads(self.client.get_object(key).decode("utf-8"))
            seals.append(BatchSeal(**data))
        return sorted(seals, key=lambda seal: seal.sequence)

    def last_seal(self) -> BatchSeal | None:
        seals = self._list_seals()
        return seals[-1] if seals else None

    def _lock_headers(self, content_type: str, now: datetime) -> dict[str, str]:
        retain_until = (now + timedelta(days=self.retention_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        headers = {
            "content-type": content_type,
            "x-amz-object-lock-mode": "COMPLIANCE",
            "x-amz-object-lock-retain-until-date": retain_until,
        }
        if self.legal_hold:
            headers["x-amz-object-lock-legal-hold"] = "ON"
        return headers

    def ship(self, entries: Sequence[Entry]) -> BatchSeal:
        """Ship one contiguous batch; its seal is stored as a separate locked object."""
        if not entries:
            raise WormError("cannot ship an empty batch")
        previous = self.last_seal()
        sequence = 1 if previous is None else previous.sequence + 1
        previous_hash = GENESIS if previous is None else previous.terminal_hash
        prev = previous_hash
        for number, entry in enumerate(entries, start=1):
            if entry.prev != prev:
                raise WormError(f"batch entry {number} does not continue the chain")
            payload = {**asdict(entry), "hash": ""}
            if _digest(payload) != entry.hash:
                raise WormError(f"batch entry {number} hash does not match its content")
            prev = entry.hash
        now = self.clock().astimezone(UTC)
        body = "".join(
            json.dumps(asdict(entry), sort_keys=True) + "\n" for entry in entries
        ).encode()
        self.client.put_object(
            self.batch_key(sequence), body, self._lock_headers("application/x-ndjson", now)
        )
        seal = BatchSeal(
            sequence=sequence,
            count=len(entries),
            first_hash=entries[0].hash,
            terminal_hash=entries[-1].hash,
            previous_hash=previous_hash,
            shipped_at=now.isoformat(timespec="seconds"),
            retention_days=self.retention_days,
            legal_hold=self.legal_hold,
        )
        seal_body = json.dumps(asdict(seal), sort_keys=True).encode()
        self.client.put_object(
            self.seal_key(sequence), seal_body, self._lock_headers("application/json", now)
        )
        return seal

    def verify(self, *, expected_head: str | None = None) -> None:
        """Verify every sealed batch, its chain and the batch boundaries."""
        seals = self._list_seals()
        batch_keys = set(self.client.list_keys(f"{self.prefix}batches/"))
        if not seals:
            if batch_keys:
                raise WormError("batch objects exist without seals")
            if expected_head not in (None, GENESIS):
                raise WormError("no shipped batches, but an expected head was supplied")
            return
        prev = GENESIS
        for expected_sequence, seal in enumerate(seals, start=1):
            if seal.sequence != expected_sequence:
                raise WormError(
                    f"batch {expected_sequence} missing: seal sequence jumps to {seal.sequence}"
                )
            if seal.previous_hash != prev:
                raise WormError(
                    f"batch {seal.sequence} boundary broken: previous_hash={seal.previous_hash!r}, "
                    f"expected {prev!r}"
                )
            key = self.batch_key(seal.sequence)
            if key not in batch_keys:
                raise WormError(f"batch {seal.sequence} object is missing")
            lines = [
                line
                for line in self.client.get_object(key).decode("utf-8").splitlines()
                if line.strip()
            ]
            if len(lines) != seal.count:
                raise WormError(
                    f"batch {seal.sequence} is truncated: {len(lines)} records, seal says {seal.count}"
                )
            entries = [Entry.from_dict(json.loads(line)) for line in lines]
            link = seal.previous_hash
            for number, entry in enumerate(entries, start=1):
                if entry.prev != link:
                    raise WormError(f"batch {seal.sequence} record {number}: broken chain")
                payload = {**asdict(entry), "hash": ""}
                if _digest(payload) != entry.hash:
                    raise WormError(f"batch {seal.sequence} record {number}: hash mismatch")
                link = entry.hash
            if entries[0].hash != seal.first_hash:
                raise WormError(f"batch {seal.sequence} first hash does not match its seal")
            if entries[-1].hash != seal.terminal_hash:
                raise WormError(f"batch {seal.sequence} terminal hash does not match its seal")
            prev = seal.terminal_hash
        sealed_keys = {self.batch_key(seal.sequence) for seal in seals}
        extra = batch_keys - sealed_keys
        if extra:
            raise WormError(f"unsealed batch objects: {', '.join(sorted(extra))}")
        if expected_head is not None and prev != expected_head:
            raise WormError(
                f"head mismatch: shipped chain ends at {prev!r}, expected {expected_head!r}"
            )

    def set_policy(
        self,
        *,
        retention_days: int | None = None,
        legal_hold: bool | None = None,
        audit: Any | None = None,
    ) -> None:
        """Change policy for future batches; weakening it must leave an audit record."""
        new_retention = self.retention_days if retention_days is None else retention_days
        new_hold = self.legal_hold if legal_hold is None else legal_hold
        if new_retention < 1:
            raise WormError("retention_days must be at least 1")
        shortened = new_retention < self.retention_days
        removed_hold = self.legal_hold and not new_hold
        if (shortened or removed_hold) and audit is None:
            raise WormError("shortening retention or removing legal hold requires an audit log")
        if shortened and audit is not None:
            audit.record(
                input_text=f"retention_days {self.retention_days} -> {new_retention}",
                policy="audit.worm.v1",
                action="log",
                reason="worm_retention_shortened",
            )
        if removed_hold and audit is not None:
            audit.record(
                input_text="legal_hold true -> false",
                policy="audit.worm.v1",
                action="log",
                reason="worm_legal_hold_removed",
            )
        self.retention_days = new_retention
        self.legal_hold = new_hold

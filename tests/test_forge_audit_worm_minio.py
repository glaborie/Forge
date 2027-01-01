from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

from forge_audit import AuditLog, WormError, WormSink

MINIO_ENDPOINT = os.getenv("FORGE_WORM_TEST_ENDPOINT")


@pytest.mark.skipif(
    not MINIO_ENDPOINT,
    reason="set FORGE_WORM_TEST_ENDPOINT to a MinIO endpoint and bucket with Object Lock enabled",
)
def test_minio_object_lock_refuses_delete(tmp_path: Path) -> None:
    """Optional integration check against real MinIO with Object Lock enabled."""
    worm = WormSink(
        endpoint=MINIO_ENDPOINT or "",
        bucket=os.getenv("FORGE_WORM_TEST_BUCKET", "forge-audit"),
        access_key=os.getenv("FORGE_WORM_TEST_ACCESS_KEY", "minioadmin"),
        secret_key=os.getenv("FORGE_WORM_TEST_SECRET_KEY", "minioadmin"),
        prefix=f"test-{uuid.uuid4().hex}/",
        retention_days=1,
    )
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record(input_text="minio check", policy="test", action="log", reason="test")

    log.ship(worm)
    worm.verify()

    with pytest.raises(WormError, match="403|AccessDenied|denied"):
        worm.client.delete_object(worm.batch_key(1))
    worm.verify()

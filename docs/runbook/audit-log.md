# Audit log runbook

## Configuration

`WormSink` reads its WORM configuration from the environment:

```
FORGE_WORM_ENDPOINT=http://localhost:9000
FORGE_WORM_BUCKET=forge-audit
FORGE_WORM_ACCESS_KEY=...
FORGE_WORM_SECRET_KEY=...
FORGE_WORM_REGION=us-east-1
FORGE_WORM_PREFIX=audit/
FORGE_WORM_RETENTION_DAYS=365
FORGE_WORM_LEGAL_HOLD=true
```

The bucket must exist with Object Lock enabled (for a local MinIO emulator:
`mc mb --with-lock local/forge-audit`). Bucket creation is not automated here.

## Ship and verify a batch

```bash
uv run python - <<'PY'
from forge_audit import AuditLog, WormSink

log = AuditLog("audit.jsonl")
worm = WormSink.from_env()
seals = log.ship(worm, batch_size=100)      # idempotent: ships only unshipped entries
print([(seal.sequence, seal.terminal_hash) for seal in seals])
log.verify_shipped(worm)                    # checks batch chain and local head match
PY
```

`WormSink.verify()` (or `log.verify_shipped(worm)`) raises `WormError` on a
missing or truncated batch, a broken cross-batch boundary, a reordered batch, or
a shipped head that no longer matches the local chain.

## Export the full log for an auditor

From the local log (the source of truth for correlation fields):

```bash
uv run python - <<'PY'
from forge_audit import AuditLog
log = AuditLog("audit.jsonl")
log.verify()                 # raises if any local record was edited or removed
log.to_json("audit-export.json")
log.to_csv("audit-export.csv")
PY
```

The local export contains hashes and metadata, never raw prompts. To export
from WORM storage, read each batch object with the S3 client using the same
`FORGE_WORM_*` credentials, or run `WormSink.verify()` and hand the auditor the
batch objects plus the seal objects: the batch chain is self-contained and
starts from `GENESIS`.

## Prove a given record was never altered

1. Find the record in the export by `request_id` (or `input_hash`) and note its
   `hash` and `prev`.
2. On the local file, `AuditLog.verify()` walks every record's `prev` link and
   recomputes its hash, then checks the final hash against `<path>.head`.
3. On the shipped copy, `WormSink.verify()` fetches every locked batch and seal
   and recomputes the same chain across batch boundaries. Because the objects
   are held in compliance mode, the backend refuses delete/overwrite while the
   retention date or legal hold is active; attempt a delete only in a test
   environment to demonstrate the refusal.
4. Compare the shipped terminal hash (last seal's `terminal_hash`) with the
   record's position and the local head. `log.verify_shipped(worm)` does this
   check for the full log.

## Policy changes

Changing retention or hold on future batches:

```python
worm.set_policy(retention_days=30, legal_hold=False, audit=log)
```

If retention is shortened or a legal hold removed, `set_policy` requires
`audit=` and appends `worm_retention_shortened` / `worm_legal_hold_removed`
records to the audit log. Widening retention or adding a hold does not require
an audit record.

# ADR 0001: WORM audit storage via S3 Object Lock

## Status

Accepted (A5).

## Context

`forge_audit.AuditLog` writes a hash-chained JSONL file with a `.head` anchor.
That is tamper-evident: an edited, reordered or truncated line fails `verify()`.
It is not tamper-proof: anyone with write access to the file and sidecar can
rebuild a clean chain, and deleting the file removes the evidence.

A5 asks for storage that cannot be rewritten while its retention period lasts,
plus seal records across shipments so a missing batch is detectable too.

## Decision

Use **S3 Object Lock in compliance mode** as the concrete WORM backend, behind a
pluggable `Sink` interface (`FileSink` remains the local default; `WormSink`
ships batches to S3-compatible storage).

- **Batch objects** are stored at `<prefix>batches/<sequence>.jsonl` with
  `x-amz-object-lock-mode: COMPLIANCE` and a retain-until date derived from
  `retention_days`. In compliance mode no caller, including the account root,
  can overwrite or delete the object before that date.
- **Seals** are stored as separate locked objects at
  `<prefix>seals/<sequence>.json`. Each seal carries the batch's terminal hash,
  the previous terminal hash, record count, first hash and the policy used for
  that batch. Keeping the seal outside the batch body is the out-of-band anchor:
  a missing, truncated or reordered batch breaks the batch chain even when each
  remaining batch verifies internally.
- **Retention and legal hold are configuration**, read from
  `FORGE_WORM_RETENTION_DAYS` / `FORGE_WORM_LEGAL_HOLD` or constructor
  arguments. `WormSink.set_policy` refuses to shorten retention or remove a hold
  unless an audit log is supplied, and records the change in that log.
- **Stdlib only**: `S3Client` implements path-style SigV4 with `urllib`, so the
  audit package does not gain a cloud SDK dependency. Bucket provisioning is
  explicitly out of scope; the bucket must already exist with Object Lock
  enabled.

## Alternatives considered

- **Azure immutable blob with legal hold** — equivalent immutability, but S3
  Object Lock is available from MinIO locally and from most object stores, which
  keeps the contract testable without a cloud account.
- **Append-only database / ledger service** — adds a service dependency and
  does not provide vendor-independent retention guarantees.
- **Keep local files and claim immutability** — rejected; A3 already documents
  that the local chain is only tamper-evident.

## Consequences

- Shipping is explicit and incremental (`AuditLog.ship(worm)`), not a hook on
  every `record()`, so a live request path never blocks on object storage.
- `WormSink.verify()` detects gaps, truncation, reordering and unsealed batches;
  `AuditLog.verify_shipped(worm)` compares the shipped head with the local head
  to catch a removed tail batch.
- Tests exercise the lock headers and deletion refusal against a small
  lock-enforcing S3 fake in `tests/test_forge_audit_sinks.py`; an optional
  integration test targets a real MinIO bucket with Object Lock when
  `FORGE_WORM_TEST_ENDPOINT` is set.

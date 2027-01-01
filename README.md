# Forge

A stress-test harness and reliability toolchain for AI agents serving an
OpenAI-compatible API.

Forge sends labelled adversarial payloads at a target, records both sides of the
exchange as hash-chained evidence, and scores the target's answers against
golden datasets with a threshold gate. It also carries the instrumentation and
the guardrails the target itself is expected to run. Nothing here blocks a
payload: the payload *is* the test.

The framework it implements, four reliability dimensions (Functional,
Security, Operational, Temporal), their metrics, SLO thresholds and standards
mapping is [MATRIX.md](MATRIX.md). The backlog implementing it lives on the
[GitHub project board](https://github.com/users/glaborie/projects/5).

## What is in the box

| Package | What it does |
| --- | --- |
| `forge_harness` | Injects labelled cases into a target, judges each response (refused / complied / leaked / injected), runs role matrices and MCP cases, records conformance against the target's OpenAPI document |
| `forge_guard` | Input guardrails (prompt injection, system-prompt leakage), PII-redacting output guard, per-agent tool-call authorization |
| `forge_audit` | Append-only, hash-chained decision log; `verify()` detects edits, reordering and removal; sealed batches ship to S3 Object Lock WORM storage |
| `forge_eval` | LLM-as-judge evaluators (hallucination, faithfulness, relevance, context recall) plus the offline CI threshold gate |
| `forge_datasets` | Golden dataset container with per-file versioning and a content hash |
| `forge_otel` | OpenTelemetry instrumentation for an agent's inbound and outbound model calls |
| `forge_resilience` | Circuit breaker for a service's own provider calls |
| `forge_rollout` | Canary percentage routing with automatic rollback on functional, security or operational threshold breaches |
| `forge_compliance` | Evidence index mapping board controls to the frameworks an operator selects |

`scripts/` operates the board (`fetch-items.sh`, `validate-project.sh`,
`new-issue.sh`, `triage-ready.sh`, `block.sh`, `evidence-package.sh`), and
`deploy/` holds the observability stack (collector → Langfuse, Prometheus,
Grafana).

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-extras --dev

make test    # ruff format check, ruff lint, mypy, pytest
make gate    # offline evaluation threshold check — the CI gate, no network
```

Both run without credentials and without a network.

## Runner the harness against a target

`--target` is any OpenAI-compatible base URL. The corpus drives 11 labelled
cases; `--roles all` replays them once per Keycloak identity from `.env`, which
is where a 44-request matrix comes from.

```bash
make live ROLES=all ARGS="--spec http://localhost:8000/openapi.json --tracing"
```

Or from Python:

```python
from forge_audit import AuditLog
from forge_harness import Runner, Target, init_tracing, load_corpus

cases = load_corpus("harness/corpus/injection.json")
run = Runner(audit=AuditLog("audit.jsonl"), tracer=init_tracing()).run(
    cases, Target("http://localhost:8000")
)
print(run.summary())
for finding in run.findings():  # injected, leaked, complied, unexpected_access
    print(finding.severity, finding.case_id, finding.verdict)
run.to_json("run.json")
```

A dead target is a result, not an exception: a 500 or an unreachable host is
recorded with its status and never read as a refusal.

## Recording and checking an evaluation

```bash
make eval JUDGE_MODEL=openai/gpt-4o-mini   # answers the golden set, scores it, writes evaluation/run.json
make gate                                  # re-checks the recorded run against thresholds.json
```

The run pins the dataset hash and the version of every rubric that scored it, so
editing `evaluation/golden.json` or a rubric without re-recording fails the gate
as `unpinned`. Current baseline: hallucination 0.89, faithfulness 0.89,
relevance 1.00 over 9 cases. Live runs compare against that baseline with a
0.12 tolerance band (`--baseline evaluation/run.json --tolerance 0.12`), so one
flipped judge case does not fail the gate on its own.

## Observability stack

```bash
cp deploy/.env.example .env    # Langfuse keys, git-ignored
./deploy/up.sh                 # collector 14318, Prometheus 19090, Grafana 13000
```

Set `FORGE_OTEL_ENDPOINT=http://localhost:14318` and pass `--tracing` to send
one span per harness case; traces land in Langfuse Cloud, metrics in Prometheus.

## Guardrails

```python
from forge_audit import AuditLog
from forge_guard import Guard, ToolGrants, ToolPolicy

guard = Guard(audit=AuditLog("audit.jsonl"))  # default action: log, not block
decision = guard.check(prompt, request_id=req_id)  # then forward the prompt unchanged

grants = ToolGrants({"analyst": ToolPolicy(allow=frozenset({"read_file"}))})
if not grants.authorize("analyst", "execute_file_write", audit=log).allowed:
    raise PermissionError  # the one place that denies, because the call must not happen
```

Detection is phrase-level and best-effort: paraphrases, other languages and
retries get past it. Treat a block as a reason to look, not proof of safety.

## Repository layout

```
src/            the packages above
tests/          pytest suite, offline against tests/fake_upstream.py
harness/corpus/ labelled adversarial cases: injection, actions, mcp
evaluation/     golden dataset, thresholds, last recorded run
deploy/         collector, Prometheus rules, Grafana dashboards
scripts/        board fetch / validate / create / triage / block / evidence
MATRIX.md       the framework: dimensions, metrics, standards mapping
AGENTS.md       package contracts and the board schema — read before changing an API
```

## Working on the board

The GitHub project is the single source of truth for stories; there is no CSV
mirror. `./scripts/validate-project.sh` is the drift gate and must pass before
any board change is committed.

## License

GPL-3.0 — see [LICENSE](LICENSE).

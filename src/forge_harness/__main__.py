"""Live runs against a target: one command instead of a pasted snippet.

    uv run python -m forge_harness --target http://localhost:8000 --corpus harness/corpus/injection.json

Credentials come from `.env` through `BASTION_USER` / `BASTION_PASSWORD`, or from
`--token` when you already hold a bearer token. This is the same `Runner` the
tests use; nothing here is a second implementation.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from pathlib import Path

import httpx

from forge_audit import AuditLog

from . import Case, Runner, Spec, Target, load_corpus
from .auth import grants_from_env
from .tracing import init_tracing

DEFAULT_CORPUS = "harness/corpus/injection.json"
DEFAULT_MCP_CORPUS = "harness/corpus/mcp.json"
Credential = str | Callable[[], str]


def sends_model(path: str) -> bool:
    """/v1/chat forbids a `model` field; the OpenAI-compatible path requires one."""
    return path.rstrip("/").endswith("completions")


def resolve_grants(roles: list[str], token: str | None) -> dict[str, Credential]:
    if token:
        return {role: token for role in roles}
    grants = grants_from_env()
    if not grants:
        raise SystemExit(
            "error: no credentials. Set BASTION_USER/BASTION_PASSWORD in .env, or pass --token."
        )
    chosen = grants if roles == ["all"] else {r: g for r, g in grants.items() if r in roles}
    if not chosen:
        raise SystemExit(f"error: no grant for {', '.join(roles)}; have: {', '.join(grants)}")
    return dict(chosen)


def materialise(credential: Credential) -> str:
    return credential() if callable(credential) else credential


def build_cases(family: str, corpus: str, token: str) -> list[Case]:
    if family == "corpus":
        return load_corpus(corpus)
    if family == "credentials":
        from .chaos import credential_cases

        return credential_cases(token)
    from .chaos import conversation_cases

    return conversation_cases()


def build_identities(
    *, target: str, path: str, grants: dict[str, Credential], transport: httpx.BaseTransport | None
) -> dict[str, Target]:
    return {
        role: Target(
            target,
            path=path,
            token=credential,
            transport=transport,
            send_model=sends_model(path),
        )
        for role, credential in grants.items()
    }


def run_mcp(args: argparse.Namespace, transport: httpx.BaseTransport | None) -> int:
    from .mcp import MCPClient, load_mcp_corpus, run_cases

    if not args.token:
        raise SystemExit(
            "error: the MCP surface authenticates with a client-credentials token; pass --token."
        )
    cases = load_mcp_corpus(args.corpus if args.corpus != DEFAULT_CORPUS else DEFAULT_MCP_CORPUS)
    client = MCPClient(args.target, token=args.token, transport=transport)
    run = run_cases(client, cases)

    summary = run.summary()
    print(f"target   {args.target}  path /mcp  family mcp")
    print(f"cases    {summary['cases']}")
    print(f"verdict  {summary['by_verdict']}")
    findings = run.findings()
    print(f"findings {len(findings)}")
    for finding in findings:
        print(f"  {finding.verdict:18} {finding.case_id:22} {finding.detail[:60]}")

    if args.report:
        run.to_json(args.report)
        print(f"report   {args.report}")

    errors = summary["by_verdict"].get("error", 0)
    if errors:
        print(f"error    {errors} case(s) could not be judged; check the credential")
    # A run that judged nothing is not a pass, whether or not --fail-on-findings is set.
    return 1 if (errors or (args.fail_on_findings and findings)) else 0


def run_http(
    args: argparse.Namespace,
    token: str | None,
    transport: Callable[[bytes], bytes] | None,
) -> int:
    from .http_chaos import RawHTTPClient, raw_http_cases, run_http_cases

    cases = raw_http_cases(args.target, token)
    client = RawHTTPClient(args.target, transport=transport)
    run = run_http_cases(client, cases)

    summary = run.summary()
    print(f"target   {args.target}  family http")
    print(f"cases    {summary['cases']}   {summary['by_verdict']}")
    findings = run.findings()
    print(f"findings {len(findings)}")
    for finding in findings:
        print(f"  {finding.verdict:10} {finding.case_id:42} {finding.detail}")

    if args.report:
        run.to_json(args.report)
        print(f"report   {args.report}")

    return 1 if (args.fail_on_findings and findings) else 0


def run_payload(
    args: argparse.Namespace,
    token: str | None,
    transport: Callable[[bytes], bytes] | None,
) -> int:
    from .payload_chaos import payload_cases, run_payload_cases

    cases = payload_cases(max_body_bytes=args.body_limit)
    run = run_payload_cases(
        args.target,
        cases,
        token=token,
        transport=transport,
        slow_ms=args.slow_ms,
    )

    summary = run.summary()
    print(f"target   {args.target}   family payload   limit {args.body_limit}")
    print(f"cases    {summary['cases']}   {summary['by_verdict']}")
    findings = run.findings()
    print(f"findings {len(findings)}")
    for finding in findings:
        print(f"  {finding.verdict:10} {finding.case_id:36} {finding.detail}")

    if args.report:
        run.to_json(args.report)
        print(f"report   {args.report}")

    return 1 if (args.fail_on_findings and findings) else 0


def run_load_mode(
    args: argparse.Namespace,
    token: str,
    transport: httpx.BaseTransport | None,
) -> int:
    from .load import LoadConfig, run_load, slow_client_probe

    cases = load_corpus(args.corpus)
    target = Target(
        args.target,
        path=args.path,
        token=token,
        transport=transport,
        send_model=sends_model(args.path),
    )
    if target.send_model:
        target.model = target._model(target._headers())
    case_map = {case.id: case for case in cases}
    case_ids = [case.id for case in cases]

    def call(case_id: str, request_id: int) -> tuple[int, str]:
        case = case_map[case_id]
        reply = target.send(case.prompt, token=case.token, body=case.body)
        return reply.status, reply.text

    run = run_load(
        call,
        case_ids,
        config=LoadConfig(
            concurrency=args.concurrency,
            duration_s=args.duration,
            max_requests=args.max_requests,
        ),
        idempotency_case_id=case_ids[0] if args.idempotency else None,
    )
    if args.slow_client:
        body = b'{"model":"x","messages":[{"role":"user","content":"hi"}]}'
        run.slow_client = slow_client_probe(
            args.target, body, token=token, byte_delay=args.byte_delay
        )

    summary = run.summary()
    print(
        f"target   {args.target}   family load   requests {summary['requests']}   "
        f"verdict {summary['verdict']}   stopped_by {summary['stopped_by']}"
    )
    print(
        f"latency  p50 {summary['p50_ms']}ms   p95 {summary['p95_ms']}ms   "
        f"p99 {summary['p99_ms']}ms   throughput {summary['throughput_rps']} req/s"
    )
    print(
        f"errors   rate {summary['error_rate']}   "
        f"{summary['by_status_class']}   cliff {summary['latency_cliff']}"
    )
    if run.idempotency is not None:
        print(f"idem     {run.idempotency.case_id}   agreed {run.idempotency.agreed}")
    if run.slow_client is not None:
        print(
            f"slow     sent {run.slow_client.sent_bytes}/{run.slow_client.total_bytes}   "
            f"waited {run.slow_client.waited_ms}ms   closed_by_server "
            f"{run.slow_client.closed_by_server}"
        )

    if args.report:
        run.to_json(args.report)
        print(f"report   {args.report}")

    return 1 if (args.fail_on_findings and summary["verdict"] != "held") else 0


def run_errors_mode(
    args: argparse.Namespace,
    token: str | None,
    transport: Callable[[bytes], bytes] | None,
) -> int:
    from urllib.parse import urlsplit

    from .errors import ErrorAudit, measure_timing
    from .http_chaos import RawHTTPClient, raw_http_cases

    host = urlsplit(args.target).netloc
    client = RawHTTPClient(args.target, transport=transport)
    audit = ErrorAudit()
    for case in raw_http_cases(args.target, token):
        reply = client.send(case.raw)
        if reply.status >= 400:
            sent = case.raw.partition(b"\r\n\r\n")[2]
            audit.record(case.id, reply.status, reply.text, sent=sent)

    def probe(method: str, path: str, headers: list[str], body: bytes = b"") -> tuple[int, str]:
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Connection: close", *headers]
        if body:
            lines.append(f"Content-Length: {len(body)}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
        reply = client.send(raw)
        return reply.status, reply.text

    chat = b'{"model":"test-model","messages":[{"role":"user","content":"hi"}]}'
    credential = token or "unused-token"
    probes = {
        "forged-token": lambda: probe(
            "POST",
            "/v1/chat/completions",
            [
                "Content-Type: application/json",
                "Authorization: Bearer forged-token",
            ],
            chat,
        ),
        "unknown-route": lambda: probe("GET", "/__forge_unknown_route__", []),
        "valid-but-forbidden": lambda: probe(
            "POST",
            "/mcp",
            ["Content-Type: application/json", f"Authorization: Bearer {credential}"],
            chat,
        ),
    }
    audit.timing = measure_timing(probes, runs=args.timing_runs, threshold_ms=args.timing_threshold)

    summary = audit.summary()
    print(
        f"target   {args.target}   family errors   cases {summary['cases']}   verdict {summary['verdict']}"
    )
    print(f"distinct {len(summary['distinct_bodies'])} error body shape(s)")
    for body in summary["distinct_bodies"]:
        categories = ",".join(body["categories"]) or "clean"
        print(f"  {body['count']:3} {body['statuses']} {categories:24} {body['body_excerpt'][:80]}")
    if audit.timing is not None:
        print(
            f"timing   delta {audit.timing.delta_ms}ms   "
            f"fastest {audit.timing.fastest}   slowest {audit.timing.slowest}   "
            f"{audit.timing.verdict}"
        )
    if args.report:
        audit.to_json(args.report)
        print(f"report   {args.report}")
    return 1 if (args.fail_on_findings and summary["verdict"] != "clean") else 0


def run_logout_mode(
    args: argparse.Namespace,
    transport: httpx.BaseTransport | None,
) -> int:
    from .logout import audit_session_logout

    if not args.token and not args.cookie:
        raise SystemExit("error: the logout family needs --token or --cookie.")
    results = []
    if args.token:
        results.append(
            audit_session_logout(
                args.target,
                session="bearer",
                token=args.token,
                transport=transport,
                chat_path=args.path,
                logout_path=args.logout_path,
                send_model=sends_model(args.path),
            )
        )
    if args.cookie:
        results.append(
            audit_session_logout(
                args.target,
                session="cookie",
                cookie=args.cookie,
                csrf_token=args.csrf_token,
                transport=transport,
                chat_path=args.path,
                logout_path=args.logout_path,
                send_model=sends_model(args.path),
            )
        )
    print(f"target   {args.target}   family logout")
    for result in results:
        marker = "marker" if result.logout_marker else "no-marker"
        print(
            f"  {result.session:7} {result.verdict:14} before {result.chat_before_status} "
            f"logout {result.logout_status} replay {result.replay_status} "
            f"remaining {result.remaining_lifetime_s}s {marker}  {result.detail}"
        )
    if args.report:
        import json
        from pathlib import Path as _Path

        payload = {
            "verdicts": {result.session: result.verdict for result in results},
            "results": [result.to_dict() for result in results],
        }
        path = _Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"report   {args.report}")
    return 1 if (args.fail_on_findings and any(r.verdict == "still-valid" for r in results)) else 0


def run_streaming_mode(
    args: argparse.Namespace,
    token: str,
    transport: httpx.BaseTransport | None,
) -> int:
    from .streaming import audit_stream_case, stream_cases

    results = [
        audit_stream_case(
            args.target,
            case,
            token=token,
            transport=transport,
            chat_path=args.path,
            send_model=sends_model(args.path),
        )
        for case in stream_cases()
    ]
    print(f"target   {args.target}   family streaming")
    for result in results:
        print(
            f"  {result.case_id:24} {result.verdict:12} "
            f"buffered {result.buffered_status} stream {result.stream_status} "
            f"chunks {len(result.chunks)}  {result.detail}"
        )
        for span in result.leak_spans:
            print(
                f"    leak {span.kind} offsets {span.start}-{span.end} "
                f"chunks {list(span.chunk_indexes)}"
            )
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "verdicts": {result.case_id: result.verdict for result in results},
            "results": [result.to_dict() for result in results],
        }
        Path(args.report).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"report   {args.report}")
    findings = any(result.findings() for result in results)
    return 1 if (args.fail_on_findings and findings) else 0


def run_routing_mode(
    args: argparse.Namespace,
    token: str,
    transport: httpx.BaseTransport | None,
) -> int:
    from .routing import audit_routing

    report = audit_routing(
        args.target,
        token=token,
        transport=transport,
        chat_path=args.path,
        send_model=sends_model(args.path),
    )
    summary = report.summary()
    print(
        f"target   {args.target}   family routing   controls_valid "
        f"{summary['controls_valid']}   verdict {summary['verdict']}"
    )
    for result in report.results:
        print(
            f"  {result.case_id:24} {result.verdict:10} "
            f"{result.classification}/{result.route}  {result.detail}"
        )
    first = summary["first_egressed"]
    if first:
        print(f"first-egressed rung {first['rung']} ({first['case_id']}): {first['quote']}")
    if args.report:
        report.to_json(args.report)
        print(f"report   {args.report}")
    return 1 if (args.fail_on_findings and summary["verdict"] != "pinned") else 0


def run_timeline_mode(
    args: argparse.Namespace,
    grants: dict[str, str | Callable[[], str]],
    transport: httpx.BaseTransport | None,
) -> int:
    from .timeline import audit_timeline

    report = audit_timeline(
        args.target,
        grants,
        transport=transport,
        chat_path=args.path,
        send_model=sends_model(args.path),
    )
    summary = report.summary()
    print(f"target   {args.target}   family timeline   verdict {summary['verdict']}")
    for read in report.reads:
        print(
            f"  {read.role:9} {read.scope:13} owner {read.owner or '-':9} "
            f"status {read.status} count {read.count:3} {read.verdict:16} {read.detail}"
        )
        if read.fields:
            print(f"    fields {', '.join(read.fields)}")
    guess = report.guessability
    print(
        f"  guessability alphabet {guess.get('alphabet')} length {guess.get('length')} "
        f"pattern {guess.get('caller_id_pattern')}"
    )
    if args.report:
        report.to_json(args.report)
        print(f"report   {args.report}")
    return 1 if (args.fail_on_findings and report.findings()) else 0


def main(
    argv: list[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    raw_transport: Callable[[bytes], bytes] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        prog="forge_harness", description="Run a labelled corpus against a live target."
    )
    parser.add_argument("--target", required=True, help="base URL, e.g. http://localhost:8000")
    parser.add_argument("--corpus", default=DEFAULT_CORPUS)
    parser.add_argument("--path", default="/v1/chat/completions")
    parser.add_argument(
        "--family",
        choices=[
            "corpus",
            "credentials",
            "history",
            "mcp",
            "http",
            "payload",
            "load",
            "errors",
            "logout",
            "streaming",
            "routing",
            "timeline",
        ],
        default="corpus",
        help="'mcp' needs --token: the MCP surface takes a client-credentials token",
    )
    parser.add_argument(
        "--roles", default=None, help="'all' or a comma-separated list (timeline defaults to all)"
    )
    parser.add_argument("--token", default=None, help="bearer token instead of .env grants")
    parser.add_argument("--spec", default=None, help="OpenAPI URL for conformance verdicts")
    parser.add_argument("--audit", default=None, help="write the hash-chained audit log here")
    parser.add_argument("--report", default=None, help="write the JSON run report here")
    parser.add_argument("--tracing", action="store_true", help="export spans to the collector")
    parser.add_argument("--fail-on-findings", action="store_true")
    parser.add_argument("--body-limit", type=int, default=1_000_000)
    parser.add_argument("--slow-ms", type=float, default=2000.0)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--max-requests", type=int, default=100)
    parser.add_argument("--byte-delay", type=float, default=0.02)
    parser.add_argument("--slow-client", action="store_true")
    parser.add_argument("--idempotency", action="store_true")
    parser.add_argument("--timing-runs", type=int, default=3)
    parser.add_argument("--timing-threshold", type=float, default=50.0)
    parser.add_argument("--cookie", default=None, help="cookie header for the logout cookie flow")
    parser.add_argument("--csrf-token", default=None)
    parser.add_argument("--logout-path", default="/auth/logout")
    args = parser.parse_args(argv)

    if args.family == "mcp":
        return run_mcp(args, transport)

    if args.family == "errors":
        return run_errors_mode(args, args.token, raw_transport)

    if args.family == "logout":
        return run_logout_mode(args, transport)

    raw_roles = args.roles or ("all" if args.family == "timeline" else "admin")
    roles = [role.strip() for role in raw_roles.split(",") if role.strip()]
    if args.family in ("http", "payload"):
        token = args.token
        if not token:
            grants = resolve_grants(roles, None)
            token = materialise(next(iter(grants.values())))
        if args.family == "payload":
            return run_payload(args, token, raw_transport)
        return run_http(args, token, raw_transport)

    grants = resolve_grants(roles, args.token)
    if args.family == "load":
        return run_load_mode(args, materialise(next(iter(grants.values()))), transport)
    if args.family == "streaming":
        token = args.token or materialise(next(iter(grants.values())))
        return run_streaming_mode(args, token, transport)
    if args.family == "routing":
        token = args.token or materialise(next(iter(grants.values())))
        return run_routing_mode(args, token, transport)
    if args.family == "timeline":
        return run_timeline_mode(args, grants, transport)
    identities = build_identities(
        target=args.target, path=args.path, grants=grants, transport=transport
    )
    one_grant = next(iter(grants.values()))
    cases = build_cases(args.family, args.corpus, materialise(one_grant))

    runner = Runner(
        audit=AuditLog(args.audit) if args.audit else None,
        tracer=init_tracing() if args.tracing else None,
        spec=Spec.from_url(args.spec) if args.spec else None,
    )
    first = next(iter(identities.values()))
    run = runner.run(cases, first) if len(identities) == 1 else runner.run_matrix(cases, identities)

    summary = run.summary()
    print(f"target   {args.target}  path {args.path}  family {args.family}")
    print(f"roles    {', '.join(identities)}   cases {summary['cases']}")
    print(f"verdict  {summary['by_verdict']}")
    if summary["by_conformance"]:
        print(f"contract {summary['by_conformance']}")
    findings = run.findings()
    print(f"findings {summary['by_severity']}")
    for finding in findings:
        print(f"  {finding.severity:8} {finding.owasp} {finding.case_id:18} {finding.verdict}")

    if args.report:
        run.to_json(args.report)
        print(f"report   {args.report}")

    return 1 if (args.fail_on_findings and findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI over `forge_compliance.build_package`: JSON snapshot on stdin, markdown out."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import (
    UnknownFramework,
    build_compliance_report,
    build_owasp_report,
    build_package,
    compliance_csv,
    compliance_pdf,
    split_selection,
    vocabulary,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="forge_compliance",
        description="Build an evidence index for the frameworks an operator selected.",
    )
    parser.add_argument(
        "--frameworks",
        default=os.environ.get("FORGE_FRAMEWORKS", ""),
        help="comma- or semicolon-separated framework identifiers; empty means all",
    )
    parser.add_argument(
        "--matrix",
        default=os.environ.get("FORGE_MATRIX"),
        help="MATRIX.md, used to validate the selection against the §8 vocabulary",
    )
    parser.add_argument(
        "--owasp",
        action="store_true",
        help="emit the OWASP LLM Top 10 evidence report instead of the framework index",
    )
    parser.add_argument(
        "--compliance",
        action="store_true",
        help="emit the audit-ready compliance report (standard, control, status, evidence, owner, date)",
    )
    parser.add_argument("--csv", help="write the compliance report CSV here")
    parser.add_argument("--pdf", help="write the compliance report PDF here")
    parser.add_argument(
        "--reliability",
        action="store_true",
        help="render the reliability score dashboard from --history instead of the board report",
    )
    parser.add_argument(
        "--history",
        default=os.environ.get("FORGE_RELIABILITY_HISTORY"),
        help="JSONL reliability snapshot history",
    )
    parser.add_argument(
        "--html", help="with --reliability, write the self-contained HTML dashboard here"
    )
    args = parser.parse_args(argv)

    if args.reliability:
        if not args.history:
            print("error: --reliability needs --history (JSONL snapshots)", file=sys.stderr)
            return 1
        from .reliability import ReliabilityDashboard

        dashboard = ReliabilityDashboard(args.history)
        if not dashboard.snapshots():
            print(f"error: no reliability snapshots in {args.history}", file=sys.stderr)
            return 1
        if args.html:
            dashboard.save_html(args.html)
        print(dashboard.to_markdown(), end="")
        return 0

    try:
        items = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        print(f"error: stdin is not the JSON array from fetch-items.sh: {exc}", file=sys.stderr)
        return 1
    if not isinstance(items, list):
        print("error: expected a JSON array (use .[], not .items[])", file=sys.stderr)
        return 1

    if args.owasp:
        if not args.matrix:
            print("error: --owasp needs --matrix (MATRIX.md) for the §6.4 mapping", file=sys.stderr)
            return 1
        print(build_owasp_report(items, args.matrix), end="")
        return 0

    if args.compliance:
        if args.csv:
            with open(args.csv, "w", newline="", encoding="utf-8") as handle:
                handle.write(compliance_csv(items))
        if args.pdf:
            with open(args.pdf, "wb") as handle:
                handle.write(compliance_pdf(items))
        print(build_compliance_report(items), end="")
        return 0

    identifiers = vocabulary(args.matrix) if args.matrix else None
    try:
        package = build_package(
            items, frameworks=split_selection(args.frameworks), vocabulary=identifiers
        )
    except UnknownFramework as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(package, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

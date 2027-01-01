from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "evidence-package.sh"

ITEMS = [
    {
        "type": "Issue",
        "number": 19,
        "title": "D2. Deploy output guardrails",
        "status": "Done",
        "milestone": "M2 Guardrails",
        "dimension": "Security",
        "epic": "Epic D",
        "standard": "OWASP LLM Top 10; Swiss FADP",
        "url": "https://example.test/19",
    },
    {
        "type": "Issue",
        "number": 57,
        "title": "H4. Reconcile the audit ledger",
        "status": "Backlog",
        "milestone": "M1 Baseline",
        "dimension": "Cross-cutting",
        "epic": "Epic H",
        "standard": "EU AI Act; Swiss FADP",
        "url": "",
    },
    {
        "type": "PullRequest",
        "number": 77,
        "title": "chore: a pull request",
        "status": "",
        "milestone": "",
        "dimension": "",
        "epic": "",
        "standard": "Swiss FADP",
        "url": "",
    },
]


def run(
    *args: str, stdin: str | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(SCRIPT), *args],
        input=stdin if stdin is not None else json.dumps(ITEMS),
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def test_filter_keeps_only_the_requested_standard() -> None:
    result = run("Swiss FADP")

    assert result.returncode == 0
    assert "Evidence package: Swiss FADP" in result.stdout
    assert "D2. Deploy output guardrails" in result.stdout
    assert "H4. Reconcile the audit ledger" in result.stdout
    assert "2 control(s)." in result.stdout


def test_filter_excludes_other_standards() -> None:
    result = run("EU AI Act")

    assert "H4. Reconcile the audit ledger" in result.stdout
    assert "D2. Deploy output guardrails" not in result.stdout


def test_pull_requests_are_not_controls() -> None:
    result = run("Swiss FADP")

    assert "chore: a pull request" not in result.stdout


def test_a_selected_framework_with_no_controls_says_so() -> None:
    result = run("CoE AI Convention")

    assert result.returncode == 0
    assert "No control references the selected frameworks." in result.stdout


def test_without_a_filter_every_standard_appears() -> None:
    result = run()

    assert "Evidence package: all standards" in result.stdout
    assert "OWASP LLM Top 10" in result.stdout
    assert "EU AI Act" in result.stdout
    # One row per (standard, control) pair: two standards on each of two items.
    assert "4 control(s)." in result.stdout


def test_a_bare_object_is_rejected_with_a_pointer() -> None:
    result = run(stdin=json.dumps({"items": ITEMS}))

    assert result.returncode == 1
    assert "use .[], not .items[]" in result.stderr


def test_invalid_json_is_rejected() -> None:
    result = run(stdin="not json")

    assert result.returncode == 1
    assert "not the JSON array" in result.stderr


def test_the_operator_can_select_several_frameworks() -> None:
    result = run("EU AI Act,Swiss FADP")

    assert result.returncode == 0
    assert "Evidence package: EU AI Act, Swiss FADP" in result.stdout
    assert "D2. Deploy output guardrails" in result.stdout
    assert "H4. Reconcile the audit ledger" in result.stdout


def test_the_selection_is_recorded_as_the_operators_decision() -> None:
    result = run("Swiss FADP")

    assert "Frameworks selected by the operator" in result.stdout
    assert "does not decide applicability" in result.stdout


def test_the_selection_can_come_from_the_environment() -> None:
    env = {**os.environ, "FORGE_FRAMEWORKS": "EU AI Act"}

    result = run(env=env)

    assert "Evidence package: EU AI Act" in result.stdout
    assert "D2. Deploy output guardrails" not in result.stdout


def test_a_framework_outside_the_vocabulary_is_rejected() -> None:
    result = run("GDPR")

    assert result.returncode == 1
    assert "not a Standard identifier: GDPR" in result.stderr
    assert "Swiss FADP" in result.stderr


def test_owasp_report_is_exported_from_the_same_script() -> None:
    result = run("--owasp")

    assert result.returncode == 0
    assert result.stdout.startswith("# OWASP LLM Top 10 evidence report")
    assert "LLM01" in result.stdout and "LLM10" in result.stdout
    assert "## Missing categories" in result.stdout
    assert "LLM02" in result.stdout and "covered" in result.stdout


def test_compliance_report_writes_markdown_csv_and_pdf(tmp_path: Path) -> None:
    csv_path = tmp_path / "report.csv"
    pdf_path = tmp_path / "report.pdf"

    result = run("--compliance", "--csv", str(csv_path), "--pdf", str(pdf_path))

    assert result.returncode == 0
    assert result.stdout.startswith("# Audit-ready compliance report")
    assert "| Standard | Control | Status |" in result.stdout
    assert csv_path.read_text().startswith("standard,control,status,evidence_artifact,owner,date")
    assert pdf_path.read_bytes().startswith(b"%PDF-1.4")

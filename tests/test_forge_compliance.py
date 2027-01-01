"""The importable API a dashboard will call, independent of the shell wrapper."""

from __future__ import annotations

import pytest

from forge_compliance import (
    UnknownFramework,
    build_compliance_report,
    build_owasp_report,
    build_package,
    compliance_csv,
    compliance_pdf,
    owasp_categories,
    split_selection,
    vocabulary,
)

ITEMS = [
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
        "type": "Issue",
        "number": 19,
        "title": "D2. Deploy output guardrails",
        "status": "Done",
        "milestone": "M2 Guardrails",
        "dimension": "Security",
        "epic": "Epic D",
        "standard": "Swiss FADP",
        "url": "",
    },
]


def test_the_vocabulary_comes_from_the_matrix() -> None:
    identifiers = vocabulary("MATRIX.md")

    assert "Swiss FADP" in identifiers
    assert "FINMA" in identifiers
    assert len(identifiers) >= 13
    assert "Standard" not in identifiers


def test_split_accepts_both_separators() -> None:
    assert split_selection("Swiss FADP, FINMA;EU AI Act") == [
        "Swiss FADP",
        "FINMA",
        "EU AI Act",
    ]


def test_rows_are_sorted_by_framework_then_number() -> None:
    package = build_package(ITEMS)

    positions = [package.index("EU AI Act"), package.index("Swiss FADP | 19")]
    assert positions == sorted(positions)


def test_an_unknown_framework_raises_with_the_valid_list() -> None:
    with pytest.raises(UnknownFramework) as caught:
        build_package(ITEMS, frameworks=["GDPR"], vocabulary=("Swiss FADP",))

    assert caught.value.unknown == ("GDPR",)
    assert "valid: Swiss FADP" in str(caught.value)


def test_without_a_vocabulary_the_selection_is_not_checked() -> None:
    """A caller that has already validated must not be forced to pass the list."""

    assert "Swiss FADP" in build_package(ITEMS, frameworks=["Swiss FADP"])


def test_the_selection_is_recorded_in_the_header() -> None:
    assert build_package(ITEMS, frameworks=["FINMA"]).startswith("# Evidence package: FINMA")
    assert build_package(ITEMS).startswith("# Evidence package: all standards")


def test_owasp_mapping_is_read_from_the_matrix() -> None:
    categories = owasp_categories("MATRIX.md")

    assert [category.id for category in categories] == [
        f"LLM{number:02d}" for number in range(1, 11)
    ]
    by_id = {category.id: category for category in categories}
    assert by_id["LLM01"].controls == ("D1",)
    assert by_id["LLM02"].controls == ("D2",)
    assert by_id["LLM06"].controls == ("D4",)
    assert by_id["LLM03"].controls == ()


def test_owasp_report_covers_done_controls_and_highlights_missing_categories() -> None:
    items = [
        *ITEMS,
        {
            "type": "Issue",
            "number": 18,
            "title": "D1. Deploy input guardrails",
            "status": "Done",
            "url": "https://example.test/18",
        },
    ]

    report = build_owasp_report(items, "MATRIX.md")

    assert "LLM01" in report
    assert "[18](https://example.test/18) D1. Deploy input guardrails (Done)" in report
    assert "| LLM02 | Sensitive Information Disclosure | `D2` output PII redaction | " in report
    assert "19 D2. Deploy output guardrails (Done) | covered |" in report
    assert "- **LLM03 Supply Chain** — no Forge control mapped" in report
    assert "- **LLM06 Excessive Agency** — no story for D4" in report
    assert "LLM10" in report


def test_compliance_report_includes_contract_fields_and_gaps_by_standard() -> None:
    items = [
        {
            "type": "Issue",
            "number": 57,
            "title": "H4. Reconcile the audit ledger",
            "status": "Backlog",
            "standard": "EU AI Act",
            "url": "https://example.test/57",
            "assignees": "glaborie",
            "date": "2026-11-21T10:00:00Z",
            "artifact": "",
        },
        {
            "type": "Issue",
            "number": 19,
            "title": "D2. Deploy output guardrails",
            "status": "Done",
            "standard": "Swiss FADP",
            "url": "https://example.test/19",
            "artifact": "https://example.test/pr/20",
            "owner": "alice",
            "date": "2026-11-21T12:00:00Z",
        },
        {
            "type": "Issue",
            "number": 50,
            "title": "Internal story",
            "status": "Done",
            "standard": "N/A",
            "url": "",
        },
    ]

    report = build_compliance_report(items)
    assert "| Standard | Control | Status | Evidence artifact | Owner | Date |" in report
    assert (
        "| EU AI Act | [57](https://example.test/57) H4. Reconcile the audit ledger "
        "| Backlog | https://example.test/57 | glaborie | 2026-11-21T10:00:00Z |" in report
    )
    assert (
        "| Swiss FADP | [19](https://example.test/19) D2. Deploy output guardrails "
        "| Done | https://example.test/pr/20 | alice | 2026-11-21T12:00:00Z |" in report
    )
    assert "Internal story" not in report
    assert "- **EU AI Act** — 1 gap(s): [57](https://example.test/57)" in report
    assert "Swiss FADP" not in report.split("## Gaps by standard")[1]

    csv_text = compliance_csv(items)
    assert csv_text.splitlines()[0] == ("standard,control,status,evidence_artifact,owner,date")
    assert "EU AI Act," in csv_text

    pdf = compliance_pdf(items)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")

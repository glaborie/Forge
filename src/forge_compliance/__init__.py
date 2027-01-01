"""Turn a project snapshot into an evidence index for selected frameworks.

The operator chooses the frameworks; this module records that choice. It never
infers applicability from a target's sector or jurisdiction — FINMA applies
because someone said the target is supervised, not because it behaves like a bank.

Importable on purpose: the CLI is a thin wrapper, so a dashboard can call the
same function without shelling out or reimplementing the report.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .reliability import DEFAULT_WEIGHTS as DEFAULT_WEIGHTS
from .reliability import DIMENSIONS as DIMENSIONS
from .reliability import DimensionScore as DimensionScore
from .reliability import ReliabilityDashboard as ReliabilityDashboard
from .reliability import ReliabilityError as ReliabilityError
from .reliability import ReliabilitySnapshot as ReliabilitySnapshot
from .reliability import compute_reliability as compute_reliability
from .reliability import weighted_geometric_mean as weighted_geometric_mean

_SECTION = "## 8. Appendix"
_ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|")
_OWASP_SECTION = "### 6.4 Detail: OWASP LLM Top 10"
_OWASP_ROW = re.compile(r"^\|\s*(LLM\d{2})\s*\|\s*([^|]+?)\s*\|\s*(.*?)\s*\|")
_STORY_CODE = re.compile(r"^([A-Z]\d+)\b")


class UnknownFramework(ValueError):
    """A selected name is not in the MATRIX §8 vocabulary."""

    def __init__(self, unknown: Sequence[str], vocabulary: Sequence[str]) -> None:
        self.unknown = tuple(unknown)
        self.vocabulary = tuple(vocabulary)
        super().__init__(
            f"not a Standard identifier: {', '.join(self.unknown)}\n"
            f"valid: {'; '.join(self.vocabulary)}"
        )


def vocabulary(matrix_path: str | Path) -> tuple[str, ...]:
    """Read the identifiers from the §8 table, the one home for the list."""
    identifiers: list[str] = []
    inside = False
    for line in Path(matrix_path).read_text(encoding="utf-8").splitlines():
        if line.startswith(_SECTION):
            inside = True
            continue
        if inside and line.startswith("### "):
            break
        if inside:
            match = _ROW.match(line)
            if match:
                identifiers.append(match.group(1))
    return tuple(identifiers)


@dataclass(frozen=True)
class OwaspCategory:
    id: str
    risk: str
    control_text: str
    controls: tuple[str, ...]


def owasp_categories(matrix_path: str | Path) -> tuple[OwaspCategory, ...]:
    """Read the §6.4 OWASP mapping, the one home for risk-to-control pairs."""
    categories: list[OwaspCategory] = []
    inside = False
    for line in Path(matrix_path).read_text(encoding="utf-8").splitlines():
        if line.startswith(_OWASP_SECTION):
            inside = True
            continue
        if inside and line.startswith(("### ", "## ")):
            break
        if not inside:
            continue
        match = _OWASP_ROW.match(line)
        if match:
            control_text = match.group(3).strip()
            categories.append(
                OwaspCategory(
                    match.group(1),
                    match.group(2).strip(),
                    control_text,
                    tuple(re.findall(r"`([A-Z]\d+)`", control_text)),
                )
            )
    return tuple(categories)


def build_owasp_report(items: Iterable[dict[str, Any]], matrix_path: str | Path) -> str:
    """Markdown report mapping security controls to every OWASP LLM Top 10 category."""
    categories = owasp_categories(matrix_path)
    stories: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        if item.get("type") != "Issue":
            continue
        match = _STORY_CODE.match((item.get("title") or "").strip())
        if match:
            stories.setdefault(match.group(1), []).append(item)

    rows: list[str] = []
    missing: list[str] = []
    for category in categories:
        matched = [story for code in category.controls for story in stories.get(code, [])]
        done = [story for story in matched if (story.get("status") or "").lower() == "done"]
        if done:
            status = "covered"
        elif matched:
            status = "planned"
        else:
            status = "missing"
        if status == "missing":
            reason = (
                "no Forge control mapped"
                if not category.controls
                else f"no story for {', '.join(category.controls)}"
            )
            missing.append(f"- **{category.id} {category.risk}** — {reason}")
        refs = []
        for story in matched:
            number = story.get("number")
            url = story.get("url") or ""
            title = (story.get("title") or "").strip()
            label = f"[{number}]({url}) {title}" if url else f"{number} {title}"
            state = story.get("status") or ""
            refs.append(f"{label} ({state})".replace("|", "\\|"))
        rows.append(
            "| "
            + " | ".join(
                [
                    category.id,
                    category.risk.replace("|", "\\|"),
                    category.control_text.replace("|", "\\|"),
                    "<br>".join(refs),
                    status,
                ]
            )
            + " |"
        )

    out = [
        "# OWASP LLM Top 10 evidence report",
        "",
        (
            "Categories and control mappings come from MATRIX.md §6.4. A category is covered "
            "only when at least one mapped story is Done on the board."
        ),
        "",
        "| ID | Risk | Forge control | Stories | Status |",
        "| :--- | :--- | :--- | :--- | :--- |",
        *rows,
        "",
        "## Missing categories",
        "",
        *(missing or ["No category is missing Done evidence."]),
        "",
    ]
    return "\n".join(out)


def _compliance_rows(
    items: Iterable[dict[str, Any]],
) -> list[tuple[str, int, dict[str, Any]]]:
    rows: list[tuple[str, int, dict[str, Any]]] = []
    for item in items:
        if item.get("type") != "Issue":
            continue
        claims = [part.strip() for part in (item.get("standard") or "").split(";") if part.strip()]
        for name in claims:
            if name == "N/A":
                continue
            rows.append((name, int(item.get("number") or 0), item))
    rows.sort(key=lambda row: (row[0], row[1]))
    return rows


def _compliance_fields(item: dict[str, Any]) -> tuple[str, str, str, str, str]:
    number = item.get("number")
    url = item.get("url") or ""
    control = f"[{number}]({url}) {(item.get('title') or '').strip()}" if url else str(number)
    status = str(item.get("status") or "")
    artifact = str(item.get("artifact") or url)
    owner = str(item.get("assignees") or item.get("owner") or "unassigned")
    date = str(
        item.get("date")
        or item.get("closedat")
        or item.get("updatedat")
        or item.get("updatedAt")
        or ""
    )
    return control, status, artifact, owner, date


def build_compliance_report(items: Iterable[dict[str, Any]]) -> str:
    """Audit-ready markdown report: standard, control, status, evidence, owner, date."""
    rows = _compliance_rows(items)
    out = [
        "# Audit-ready compliance report",
        "",
        "| Standard | Control | Status | Evidence artifact | Owner | Date |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    gaps: dict[str, list[str]] = {}
    for standard, _, item in rows:
        control, status, artifact, owner, date = _compliance_fields(item)
        cells = [standard, control, status, artifact, owner, date]
        out.append("| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |")
        if status.lower() != "done":
            gaps.setdefault(standard, []).append(f"{control} ({status or 'no status'})")
    out += ["", "## Gaps by standard", ""]
    if not gaps:
        out.append("No gaps: every control is Done.")
    else:
        for standard in sorted(gaps):
            out.append(
                f"- **{standard}** — {len(gaps[standard])} gap(s): " + "; ".join(gaps[standard])
            )
    out.append("")
    return "\n".join(out)


def compliance_csv(items: Iterable[dict[str, Any]]) -> str:
    """The compliance report rows as CSV."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["standard", "control", "status", "evidence_artifact", "owner", "date"])
    for standard, _, item in _compliance_rows(items):
        control, status, artifact, owner, date = _compliance_fields(item)
        writer.writerow([standard, control, status, artifact, owner, date])
    return buffer.getvalue()


def compliance_pdf(items: Iterable[dict[str, Any]]) -> bytes:
    """The compliance report as a minimal single-page PDF, same writer as forge_eval."""
    lines = build_compliance_report(items).splitlines()
    commands = ["BT", "/F1 7 Tf", "30 810 Td", "10 TL"]
    for line in lines:
        escaped = line[:180].replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        commands.append(f"({escaped.encode('latin-1', 'replace').decode('latin-1')}) Tj T*")
    commands.append("ET")
    stream = "\n".join(commands).encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{index} 0 obj\n".encode())
        out.extend(obj)
        out.extend(b"\nendobj\n")
    xref = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n".encode())
    out.extend(f"startxref\n{xref}\n%%EOF\n".encode())
    return bytes(out)


def split_selection(selection: str) -> list[str]:
    """Accept `A,B` or `A; B` because both spellings reach us from a shell."""
    return [part.strip() for part in re.split(r"[,;]", selection) if part.strip()]


def build_package(
    items: Iterable[dict[str, Any]],
    *,
    frameworks: Iterable[str] = (),
    vocabulary: Sequence[str] | None = None,
) -> str:
    """Markdown rows of `(framework, control)`, one per claim on the board."""
    wanted = [name for name in (f.strip() for f in frameworks) if name]
    if vocabulary is not None:
        unknown = [name for name in wanted if name not in vocabulary]
        if unknown:
            raise UnknownFramework(unknown, vocabulary)

    rows: list[tuple[str, int, dict[str, Any]]] = []
    for item in items:
        if item.get("type") != "Issue":
            continue
        claims = [part.strip() for part in (item.get("standard") or "").split(";") if part.strip()]
        for name in claims:
            if wanted and name not in wanted:
                continue
            rows.append((name, int(item.get("number") or 0), item))
    rows.sort(key=lambda row: (row[0], row[1]))

    title = (
        f"Evidence package: {', '.join(wanted)}" if wanted else "Evidence package: all standards"
    )
    out = [
        f"# {title}",
        "",
        (
            "Frameworks selected by the operator. The package records that selection; it does not"
            " decide applicability, and it does not assert that any control's evidence is complete."
        ),
        "",
    ]
    if not rows:
        out += [
            "No control references the selected frameworks."
            if wanted
            else "No control has a Standard value.",
            "",
        ]
        return "\n".join(out)

    out += [
        "The artifact that proves each control is named in the story.",
        "",
        "| Standard | # | Control | Status | Milestone | Dimension | Epic |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for name, number, item in rows:
        url = item.get("url") or ""
        cells = [
            name,
            f"[{number}]({url})" if url else str(number),
            (item.get("title") or "").strip(),
            item.get("status") or "",
            item.get("milestone") or "",
            item.get("dimension") or "",
            item.get("epic") or "",
        ]
        out.append("| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |")
    out += ["", f"{len(rows)} control(s).", ""]
    return "\n".join(out)

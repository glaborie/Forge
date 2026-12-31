from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def issue_node(
    number: int,
    title: str,
    *,
    parent: dict[str, Any] | None = None,
    blockers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    status = "Tracking" if title.startswith("Epic ") else "Ready"
    fields = {
        "Dimension": "Security",
        "Phase": "Baseline",
        "Priority": "P2",
        "Standard": "NIST AI RMF",
        "Status": status,
    }
    return {
        "id": f"PVTI_{number}",
        "content": {
            "__typename": "Issue",
            "number": number,
            "title": title,
            "url": f"https://example.invalid/{number}",
            "state": "OPEN",
            "parent": parent,
            "blockedBy": {"nodes": blockers or []},
        },
        "fieldValues": {
            "nodes": [{"text": value, "field": {"name": name}} for name, value in fields.items()]
        },
    }


def run_validate(
    tmp_path: Path, blocker_state: str
) -> tuple[subprocess.CompletedProcess[str], str]:
    graph = {
        "data": {
            "node": {
                "items": {
                    "nodes": [
                        issue_node(1, "Epic A"),
                        issue_node(
                            2,
                            "A1. Story",
                            parent={"number": 1, "title": "Epic A"},
                            blockers=[
                                {"number": 99, "title": "A0. Blocker", "state": blocker_state}
                            ],
                        ),
                    ]
                }
            }
        }
    }
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(json.dumps(graph))
    fake_gh = tmp_path / "gh"
    fake_gh.write_text(
        """#!/usr/bin/env bash
case "$*" in
  *--paginate*) cat "$FAKE_GRAPH" ;;
  *projectV2*) printf 'PVT_1\\n' ;;
  *) echo "unexpected gh call: $*" >&2; exit 1 ;;
esac
"""
    )
    fake_gh.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "FAKE_GRAPH": str(graph_path)}
    result = subprocess.run(
        [str(ROOT / "scripts" / "validate-project.sh"), "5", "owner"],
        cwd=ROOT,
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    fetched = subprocess.run(
        [str(ROOT / "scripts" / "fetch-items.sh"), "5", "owner"],
        cwd=ROOT,
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    return result, fetched.stdout


def test_a_closed_archived_blocker_validates(tmp_path: Path) -> None:
    result, fetched = run_validate(tmp_path, "CLOSED")

    assert result.returncode == 0, result.stderr
    assert "OK: 2 items, 1 epics, no drift" in result.stdout
    item = json.loads(fetched)[1]
    assert item["blockedby"] == "A0. Blocker"
    assert item["blockedbyopen"] == ""


def test_an_open_blocker_missing_from_the_project_still_fails(tmp_path: Path) -> None:
    result, _ = run_validate(tmp_path, "OPEN")

    assert result.returncode != 0
    assert "blocked by 'A0. Blocker', which is not an item in this project" in result.stderr

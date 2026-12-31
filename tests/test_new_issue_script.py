from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_new_issue(tmp_path: Path, *, issues: str, milestones: str, epic: str, milestone: str):
    log = tmp_path / "gh.log"
    fake_gh = tmp_path / "gh"
    fake_gh.write_text(
        """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$FAKE_LOG"
case "$1 $2" in
  "issue list") printf '%s\\n' "$FAKE_ISSUES" ;;
  "api repos/"*) printf '%s\\n' "$FAKE_MILESTONES" ;;
esac

"""
    )
    fake_gh.chmod(0o755)
    body = tmp_path / "body.md"
    body.write_text("body\n")
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "REPO": "owner/repo",
        "FAKE_LOG": str(log),
        "FAKE_ISSUES": issues,
        "FAKE_MILESTONES": milestones,
    }
    result = subprocess.run(
        [
            str(ROOT / "scripts" / "new-issue.sh"),
            "--title",
            "A9. Test",
            "--body-file",
            str(body),
            "--dimension",
            "Security",
            "--phase",
            "Baseline",
            "--priority",
            "P1",
            "--standard",
            "NIST AI RMF",
            "--milestone",
            milestone,
            "--epic",
            epic,
        ],
        cwd=ROOT,
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    return result, log.read_text() if log.exists() else ""


def test_unknown_epic_fails_before_creating_an_issue(tmp_path: Path) -> None:
    result, calls = run_new_issue(
        tmp_path, issues="[]", milestones="M1 Baseline", epic="Epic Z", milestone="M1 Baseline"
    )

    assert result.returncode != 0
    assert "no epic matching" in result.stderr
    assert "issue create" not in calls
    assert "issue edit" not in calls
    assert "project item" not in calls


def test_unknown_milestone_fails_before_creating_an_issue(tmp_path: Path) -> None:
    result, calls = run_new_issue(
        tmp_path,
        issues='[{"number": 42, "title": "Epic A"}]',
        milestones="M1 Baseline",
        epic="Epic A",
        milestone="M9 Missing",
    )

    assert result.returncode != 0
    assert "no milestone matching" in result.stderr
    assert "issue create" not in calls
    assert "issue edit" not in calls
    assert "project item" not in calls

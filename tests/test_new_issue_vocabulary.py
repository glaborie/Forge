from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_new_issue_accepts_matrix_standard_from_shared_vocabulary(tmp_path: Path) -> None:
    fake_gh = tmp_path / "gh"
    fake_gh.write_text(
        """#!/usr/bin/env bash
case "$1 $2" in
  "issue list") printf '%s\\n' '[{"number": 42, "title": "Epic A"}]' ;;
  "api repos/"*) printf '%s\\n' 'M1 Baseline' ;;
  "api user") printf 'tester\\n' ;;
  "api graphql") printf 'PVT_1\\n' ;;
  "project field-list") printf '%s\\n' '{"fields":[]}' ;;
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
    }
    result = subprocess.run(
        [
            str(ROOT / "scripts" / "new-issue.sh"),
            "--title",
            "G9. Test",
            "--body-file",
            str(body),
            "--dimension",
            "Security",
            "--phase",
            "Baseline",
            "--priority",
            "P2",
            "--standard",
            "Swiss FADP",
            "--milestone",
            "M1 Baseline",
            "--epic",
            "Epic A",
            "--dry-run",
        ],
        cwd=ROOT,
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "standard=Swiss FADP" in result.stdout
    assert "NIST AI RMF" not in (ROOT / "scripts" / "new-issue.sh").read_text()

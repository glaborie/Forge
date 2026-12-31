from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_block_sh_treats_issue_titles_as_data(tmp_path: Path) -> None:
    marker = tmp_path / "executed"
    title = f"A1. '''\n__import__('os').system('touch {marker}')\n'''"
    issues = tmp_path / "issues.json"
    issues.write_text(
        json.dumps([{"number": 1, "title": title}, {"number": 2, "title": "B2 blocker"}])
    )
    calls = tmp_path / "gh.log"
    fake_gh = tmp_path / "gh"
    fake_gh.write_text(
        """#!/usr/bin/env bash
if [[ "$1" == "issue" && "$2" == "list" ]]; then
  cat "$FAKE_ISSUES"
else
  printf '%s\\n' "$*" >> "$FAKE_LOG"
fi
"""
    )
    fake_gh.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "REPO": "owner/repo",
        "FAKE_ISSUES": str(issues),
        "FAKE_LOG": str(calls),
    }

    result = subprocess.run(
        [str(ROOT / "scripts" / "block.sh"), title, "B2"],
        cwd=ROOT,
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert not marker.exists()
    assert calls.read_text() == "issue edit 1 --repo owner/repo --add-blocked-by 2\n"

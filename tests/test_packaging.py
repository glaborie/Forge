from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_wheel_includes_every_source_package() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    included = {
        Path(path).name for path in config["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    }
    source = {path.name for path in (ROOT / "src").iterdir() if path.is_dir()}

    assert included == source

"""Locate bundled example files in both editable installs and built wheels."""

from __future__ import annotations

from importlib import resources
from pathlib import Path


def examples_dir() -> Path:
    """`examples/` at the repo root (editable install) or `arl/examples` (wheel)."""
    packaged = Path(str(resources.files("arl"))) / "examples"
    if packaged.is_dir():
        return packaged
    repo = Path(__file__).resolve().parents[2] / "examples"
    if repo.is_dir():
        return repo
    raise FileNotFoundError("bundled examples not found")

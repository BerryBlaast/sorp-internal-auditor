"""Shared pytest fixtures: path bootstrapping and nmap XML samples."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # allow `pytest` from anywhere
    sys.path.insert(0, str(ROOT))

FIXTURES = Path(__file__).parent / "fixtures" / "nmap"
ENUM_FIXTURES = Path(__file__).parent / "fixtures" / "enum"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def enum_fixture() -> Callable[[str], str]:
    def _load(name: str) -> str:
        return (ENUM_FIXTURES / name).read_text(encoding="utf-8")

    return _load


@pytest.fixture
def nmap_fixture() -> Callable[[str], str]:
    def _load(name: str) -> str:
        return (FIXTURES / name).read_text(encoding="utf-8")

    return _load


@pytest.fixture
def repo_root() -> Path:
    return ROOT

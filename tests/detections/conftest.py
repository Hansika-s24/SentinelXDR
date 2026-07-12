"""Fixtures for the detection harness."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from incident.infrastructure.db.base import Database

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def db(tmp_path):
    """A fresh SQLite-backed incident store per test."""
    dsn = f"sqlite+aiosqlite:///{(tmp_path / 'det.db').as_posix()}"
    database = Database(dsn)
    await database.create_all()
    yield database
    await database.dispose()

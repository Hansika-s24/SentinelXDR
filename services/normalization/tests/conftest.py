"""Shared pytest fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from normalization.application.service import NormalizationService
from normalization.domain.normalizers import build_default_registry
from normalization.infrastructure.event_bus import InMemoryPublisher
from normalization.main import create_app
from sentinel_core.config import CoreSettings

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def registry():
    return build_default_registry()


@pytest.fixture
def publisher() -> InMemoryPublisher:
    return InMemoryPublisher()


@pytest.fixture
def service(registry, publisher) -> NormalizationService:
    return NormalizationService(registry=registry, publisher=publisher)


@pytest.fixture
def client():
    """A TestClient wired with the in-memory publisher (no Redis needed)."""
    settings = CoreSettings(environment="test")
    app = create_app(settings)
    # lifespan builds the service; in "test" env it uses no publisher, so we
    # override with an in-memory one for assertions.
    with TestClient(app) as c:
        c.app.state.normalization_service = NormalizationService(
            registry=build_default_registry(),
            publisher=InMemoryPublisher(),
        )
        yield c

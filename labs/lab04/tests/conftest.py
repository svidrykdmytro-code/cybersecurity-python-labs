"""Спільні фікстури: ізоляція від мережі та синтетична відповідь NVD."""

import copy
import json
from typing import Any

import pytest

from labs.lab04.tests.helpers import SAMPLE_PATH


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture(scope="session")
def sample_template() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def payload(sample_template) -> dict[str, Any]:
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    return copy.deepcopy(sample_template)

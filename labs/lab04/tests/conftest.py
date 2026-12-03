import json
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Заборонити справжні HTTP-запити та прибрати успадкований ключ."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload():
    """Завантажити свіжу копію синтетичних даних для кожного тесту."""
    path = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
    return json.loads(path.read_text(encoding="utf-8"))

"""Isolated local accounts and application state for Phase 2 tests."""

from __future__ import annotations

import importlib.util
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from xeye.api import create_app
from xeye.auth import add_user
from xeye.config import Settings
from xeye.store import Store
from xeye_research.config import Config as ResearchConfig


@pytest.fixture
def system(tmp_path: Path):
    options = replace(Settings.from_env(), root=tmp_path / "data", timezone="UTC", retry_base=0.02)
    store = Store(options)
    application = create_app(options, ResearchConfig(tmp_path / "public-research"))
    with TestClient(application, base_url="http://127.0.0.1") as client:
        users = {name: add_user(store, name, "synthetic test password", admin=name == "admin")
                 for name in ("admin", "reviewer", "outside")}
        headers = {}
        for name in users:
            login = client.post("/api/session", json={"username": name, "password": "synthetic test password"})
            assert login.status_code == 200, login.text
            headers[name] = {"Authorization": "Bearer " + login.json()["token"]}
        case = client.post("/api/cases", json={"title": "Synthetic case"}, headers=headers["admin"])
        assert case.status_code == 201, case.text
        yield client, store, case.json()["id"], users, headers


@pytest.fixture
def ocr_available() -> bool:
    settings = Settings.from_env()
    return bool(shutil.which(settings.tesseract) or
                (settings.tessdata and importlib.util.find_spec("tesserocr")))

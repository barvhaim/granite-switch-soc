from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
REAL = Path(__file__).resolve().parents[2] / "playbooks"


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch, tmp_path):
    """Every test reads the fixture playbooks and no .env, whatever the shell has set."""
    from app.settings import get_settings

    monkeypatch.chdir(tmp_path)
    for name in (
        "ENDPOINT_URL",
        "MODEL_NAME",
        "MODEL_REPO",
        "ENDPOINT_TOKEN",
        "HF_TOKEN",
        "EXTRA_PLAYBOOKS_DIR",
        "RETRIEVAL",
        "STATIC_DIR",
        "ALERTS_FILE",
        "SOAR_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PLAYBOOKS_DIR", str(FIXTURES / "playbooks"))
    monkeypatch.setenv("INDEX_DIR", str(tmp_path / "index"))
    monkeypatch.setenv("STATIC_DIR", str(tmp_path / "dist"))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()

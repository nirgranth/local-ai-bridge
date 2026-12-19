import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from local_ai_bridge.config import Settings
from local_ai_bridge.main import create_app
from local_ai_bridge.security import read_token
from public_edge import PublicEdge


def pytest_configure(config):
    if config.option.basetemp is not None or "PYTEST_DEBUG_TEMPROOT" in os.environ:
        return
    parts = [part.casefold() for part in Path(tempfile.gettempdir()).resolve().parts]
    if "appdata" in parts:
        index = parts.index("appdata")
        if parts[index + 1 : index + 3] != ["local", "temp"]:
            local_temp = (
                Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "Temp"
            )
            local_temp.mkdir(parents=True, exist_ok=True)
            os.environ["PYTEST_DEBUG_TEMPROOT"] = str(local_temp)


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.delenv("LAB_MCP_TLS_CONFIG", raising=False)
    for key in ("HOST", "PORT", "DATA_DIR", "REQUESTS_PER_MINUTE"):
        monkeypatch.delenv("LAB_" + key, raising=False)
    return Settings(_env_file=None, data_dir=tmp_path / "instance")


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings), base_url="http://127.0.0.1:8787") as client:
        yield client


@pytest.fixture
def admin(client, settings):
    client.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
    return client


@pytest.fixture
def public_edge(tmp_path):
    # .test never resolves in system DNS, so the self-check must find the edge on its own.
    with PublicEdge(tmp_path / "edge", "bridge.example.test") as edge:
        yield edge

import os
import secrets
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from local_ai_bridge.main import create_app
from local_ai_bridge.security import read_token


def cli(settings, command):
    executable = Path(sys.executable).with_name("lab.exe")
    return subprocess.run(
        [executable, command],
        env={**os.environ, "LAB_DATA_DIR": str(settings.data_dir)},
        cwd=settings.data_dir.parent,
        text=True,
        capture_output=True,
        timeout=30,
    )


def test_cross_process_token_and_rotation(settings):
    missing = cli(settings, "token")
    assert missing.returncode != 0
    assert "Missing admin.dpapi" in missing.stderr
    with TestClient(create_app(settings), base_url="http://localhost") as client:
        fetched = cli(settings, "token")
        assert fetched.returncode == 0 and not fetched.stderr
        token = fetched.stdout.strip()
        response = client.get("/api/v1/status", headers={"Authorization": "Bearer " + token})
        assert response.status_code == 200
    rotated = cli(settings, "rotate-token")
    assert rotated.returncode == 0
    replacement = read_token(settings.token_file)
    assert not secrets.compare_digest(token, replacement)
    assert "lab_admin_" not in rotated.stderr + rotated.stdout

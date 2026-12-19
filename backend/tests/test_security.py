import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from local_ai_bridge.config import Settings
from local_ai_bridge.main import create_app
from local_ai_bridge.middleware import MAX_BODY
from local_ai_bridge.security import provision_token, read_token


def test_health_and_status(client, settings):
    assert client.get("/health").json() == {"status": "ok"}
    token = read_token(settings.token_file)
    response = client.get("/api/v1/status", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    status = response.json()
    assert status["database"] == "ready"
    assert status["host"] == "127.0.0.1"
    assert status["port"] == 8787
    assert status["services"] == {"management": "running", "mcp": "running"}
    assert "account_count" not in status
    assert status["uac"]["mode"] == "portable"
    assert token not in response.text
    assert token.encode() not in settings.token_file.read_bytes()
    assert token.encode() not in settings.database.read_bytes()


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "status"),
        ("GET", "workspaces"),
        ("POST", "workspaces"),
        ("GET", "mcp/clients"),
        ("PATCH", "workspaces/bad"),
        ("DELETE", "workspaces/bad"),
    ],
)
def test_auth_precedes_validation(client, method, path):
    for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic wrong"}):
        response = client.request(method, "/api/v1/" + path, headers=headers, content=b"{")
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


def test_network_guards(admin):
    assert admin.get("/health", headers={"Host": "example.com"}).status_code == 400
    assert admin.get("/health", headers={"Origin": "https://example.com"}).status_code == 403
    assert admin.get("/docs").status_code == 404
    assert admin.get("/openapi.json").status_code == 404
    for path in ("/v1/mcp", "/mcp"):
        blocked = admin.post(path)
        assert blocked.status_code == 404
        assert "content-length" not in blocked.headers
    assert admin.get("/v1/models").status_code == 404
    data = b"x" * (MAX_BODY + 1)
    for content in (data, iter([data[:-1], data[-1:]])):
        assert admin.post("/api/v1/workspaces", content=content).status_code == 413


def test_rate_limit(settings):
    settings.requests_per_minute = 2
    with TestClient(create_app(settings), base_url="http://localhost") as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/status").status_code == 401
        response = client.get("/health")
        assert response.status_code == 429
        assert 0 < int(response.headers["retry-after"]) <= 60


def test_requests_without_the_token_cannot_lock_the_owner_out(client, settings):
    for _ in range(settings.requests_per_minute):
        assert client.get("/health").status_code == 200
    assert client.get("/health").status_code == 429
    wrong = {"Authorization": "Bearer wrong"}
    assert client.get("/api/v1/status", headers=wrong).status_code == 429

    owner = {"Authorization": "Bearer " + read_token(settings.token_file)}
    assert client.post("/api/v1/web-mcp/stop", headers=owner).status_code == 200
    # The owner's own requests still have a limit.
    for _ in range(settings.requests_per_minute - 1):
        assert client.get("/api/v1/workspaces", headers=owner).status_code == 200
    assert client.get("/api/v1/workspaces", headers=owner).status_code == 429


def test_token_rotation_and_corruption(settings):
    path = settings.token_file
    old = provision_token(path)
    assert old == provision_token(path)
    new = provision_token(path, replace=True)
    assert old != new
    with TestClient(create_app(settings), base_url="http://localhost") as client:
        for token, code in [(old, 401), (new, 200)]:
            headers = {"Authorization": "Bearer " + token}
            assert client.get("/api/v1/status", headers=headers).status_code == code
    path.write_bytes(b"corrupted")
    with pytest.raises(RuntimeError, match="Cannot decrypt"):
        provision_token(path)
    assert path.read_bytes() == b"corrupted"


def test_configuration(settings, monkeypatch, tmp_path):
    env = tmp_path / ".env"
    env.write_text("LAB_PORT=9000")
    assert Settings(_env_file=env).port == 9000
    monkeypatch.setenv("LAB_PORT", "9234")
    assert Settings(_env_file=env).port == 9234
    for options in ({"host": "0.0.0.0"}, {"port": 0}, {"data_dir": "relative"}):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **options)


def test_backup_failure_removes_unverified_file(admin):
    db_path = admin.app.state.settings.database
    # Corrupt page 2's B-tree free-block header so db.backup() copies it and quick_check fails.
    raw = bytearray(db_path.read_bytes())
    raw[4100:4116] = b"\xff" * 16
    db_path.write_bytes(raw)
    res = admin.post("/api/v1/backup")
    assert res.status_code == 503
    assert res.json() == {"detail": "Backup verification failed"}
    backup_dir = admin.app.state.settings.data_dir / "backups"
    assert list(backup_dir.glob("*.sqlite3")) == []

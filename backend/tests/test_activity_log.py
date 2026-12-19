import json
import threading

from local_ai_bridge.activity_log import BYTES_PER_MB, ActivityLog
from local_ai_bridge.mcp_server.server import MCPService


def test_activity_log_redacts_filters_trims_and_clears(tmp_path):
    log_path = tmp_path / "bridge.log"
    log = ActivityLog(log_path, max_bytes=4096)
    log.write(
        level="warning",
        category="auth",
        event="tunnel.unauthorized",
        outcome="rejected",
        actor="mcp:test",
        message="Rejected bad token",
        details={
            "client_secret": "super-secret-value",
            "authorization": "Bearer secret-token",
            "nested": {"pairing_code": "123456", "path": "notes.txt"},
            "command": (
                "echo -----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY----- "
                "Bearer sample-inline-bearer-token Basic c2FtcGxlOnBhc3MxMjM="
            ),
        },
    )
    log.write(
        level="info",
        category="tool",
        event="tool.read_file",
        outcome="ok",
        actor="mcp:c1",
        message="read_file -> ok (hello.txt)",
        details={"args": {"path": "hello.txt"}, "read_chars": 42},
    )

    raw = log_path.read_text(encoding="utf-8")
    assert "super-secret-value" not in raw
    assert "secret-token" not in raw
    assert "123456" not in raw
    assert "BEGIN RSA PRIVATE KEY" not in raw
    assert "[REDACTED]" in raw
    assert "[REDACTED PRIVATE KEY]" in raw
    assert "sample-inline-bearer-token" not in raw
    assert "c2FtcGxlOnBhc3MxMjM=" not in raw
    assert "Bearer [REDACTED]" in raw
    assert "Basic [REDACTED]" in raw

    filtered = log.read(category="tool")
    assert filtered["total_lines"] == 2
    assert filtered["filtered_total"] == 1
    assert filtered["entries"][0]["event"] == "tool.read_file"

    searched = log.read(search="notes.txt")
    assert searched["filtered_total"] == 1
    assert searched["entries"][0]["event"] == "tunnel.unauthorized"

    for idx in range(60):
        log.write(category="system", event=f"bulk.{idx}", message="x" * 100)
    assert log_path.stat().st_size <= 4096
    trimmed = log.read(limit=500)
    assert trimmed["entries"][0]["event"] == "bulk.59"

    cleared = log.clear()
    assert cleared["total_lines"] == 0
    assert cleared["size_bytes"] == 0
    assert log_path.read_text(encoding="utf-8") == ""


def test_logs_endpoints_and_unauthorized_attempts_logged(admin, client, settings):
    no_auth = client.get("/api/v1/workspaces", headers={"Authorization": "Bearer wrong-xyz-secret"})
    assert no_auth.status_code == 401

    resp = admin.get("/api/v1/logs", params={"category": "auth"})
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["path"] == str(settings.log_file)
    assert payload["size_bytes"] > 0
    assert any(entry["event"] == "management.unauthorized" for entry in payload["entries"])
    assert "wrong-xyz-secret" not in json.dumps(payload)

    cleared = admin.delete("/api/v1/logs")
    assert cleared.status_code == 200
    assert cleared.json()["total_lines"] == 0
    after = admin.get("/api/v1/logs").json()
    assert after["total_lines"] == 0

    audit_rows = admin.get("/api/v1/audit").json()
    assert any(row["operation"] == "mcp.logs.clear" for row in audit_rows)


def test_public_listener_and_tool_calls_are_logged(admin, settings, tmp_path, public_edge):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "hello.txt").write_text("real-content", encoding="utf-8")
    wid = admin.post(
        "/api/v1/workspaces",
        json={"root": str(project), "read_only": False},
    ).json()["id"]
    pair = admin.post(
        "/api/v1/web-mcp/clients",
        json={
            "label": "LogClient",
            "workspace_ids": [wid],
            "tier_workspaces": "read_write",
            "write_mode": "allow_forever",
            "command_mode": "allow_forever",
            "normal_cli_tier": "full",
        },
    ).json()

    svc: MCPService = admin.app.state.web_mcp.service
    started = public_edge.start(admin)
    assert started.status_code == 200, started.text
    with public_edge.upstream_client() as http:
        assert http.get("/secret-scan").status_code == 404
        unauthorized = http.post(
            "/mcp",
            headers={"Authorization": "Bearer completely-bogus-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert unauthorized.status_code == 401
        invalid = http.get(
            "/authorize",
            params={
                "client_id": pair["client_id"],
                "redirect_uri": "https://evil.example/cb",
            },
        )
        assert invalid.status_code == 400

    read_res = svc._call(
        pair["id"],
        "read_file",
        {"workspace_id": wid, "path": "hello.txt"},
        "mcp:log-test",
        True,
        "web_mcp",
    )
    assert read_res == {"content": "real-content"}

    write_res = svc._call(
        pair["id"],
        "write_file",
        {"workspace_id": wid, "path": "note.txt", "content": "written-by-ai"},
        "mcp:log-test",
        True,
        "web_mcp",
    )
    assert write_res == {"status": "created"}

    denied_res = svc._call(
        pair["id"],
        "read_file",
        {"workspace_id": wid, "path": ".env"},
        "mcp:log-test",
        True,
        "web_mcp",
    )
    assert denied_res.isError is True

    logs = admin.get("/api/v1/logs", params={"limit": 1000}).json()
    events = {entry["event"] for entry in logs["entries"]}
    assert "tunnel.not_found" in events
    assert "tunnel.unauthorized" in events
    assert "oauth.authorize_invalid" in events
    assert "tool.read_file" in events
    assert "tool.write_file" in events
    assert "completely-bogus-token" not in json.dumps(logs)
    assert any(
        entry["event"] == "tool.read_file" and entry["outcome"] == "denied"
        for entry in logs["entries"]
    )
    assert settings.log_file.is_file()


def test_activity_log_unlimited_default_hyphenated_keys_pagination_and_errors(tmp_path):
    log_path = tmp_path / "bridge.log"
    log = ActivityLog(log_path)
    assert log.settings()["max_bytes"] == 0
    assert log.settings()["max_mb"] == 0

    log.write(
        category="auth",
        event="auth.headers",
        outcome="rejected",
        details={
            "x-api-key": "secret-api-key-1",
            "set-cookie": "session=secret-cookie-2",
            "auth-token": "secret-auth-token-3",
            "client-secret": "secret-client-4",
            "safe-field": "visible-value",
        },
    )
    raw = log_path.read_text(encoding="utf-8")
    for leaked in (
        "secret-api-key-1",
        "secret-cookie-2",
        "secret-auth-token-3",
        "secret-client-4",
    ):
        assert leaked not in raw
    assert "visible-value" in raw

    # Default unlimited log keeps all written entries without trimming.
    for idx in range(250):
        log.write(category="system", event=f"unlim.{idx}", message="y" * 400)
    assert log_path.stat().st_size > 100_000
    all_entries = log.read(limit=500)
    assert all_entries["total_lines"] == 251
    assert all_entries["filtered_total"] == 251
    assert all_entries["entries"][0]["event"] == "unlim.249"

    # Streaming pagination keeps exact total_lines and filtered_total.
    page1 = log.read(category="system", limit=10, offset=0)
    page2 = log.read(category="system", limit=10, offset=10)
    assert page1["total_lines"] == 251
    assert page1["filtered_total"] == 250
    assert page1["entries"][0]["event"] == "unlim.249"
    assert page2["entries"][0]["event"] == "unlim.239"
    assert page2["entries"][-1]["event"] == "unlim.230"

    # Lowering max_bytes trims immediately on line boundaries.
    trimmed_cfg = log.set_max_bytes(4096)
    assert trimmed_cfg["size_bytes"] <= 4096
    assert log_path.stat().st_size <= 4096
    for line in log_path.read_text(encoding="utf-8").splitlines():
        assert isinstance(json.loads(line), dict)

    # Trimming when the newest single line exceeds keep leaves an empty valid file.
    log.set_max_bytes(1024)
    log.write(category="system", event="huge", message="z" * 1000)
    assert log_path.stat().st_size == 0

    # Concurrent writes with active rollover never corrupt JSONL lines.
    log.set_max_bytes(8192)
    errors: list[Exception] = []

    def worker(worker_id: int) -> None:
        try:
            for idx in range(40):
                log.write(category="system", event=f"t{worker_id}.{idx}", message="m" * 120)
        except Exception as exc:  # pragma: no cover - surfaced by assertion below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(wid,)) for wid in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert not errors
    assert log_path.stat().st_size <= 8192
    for line in log_path.read_text(encoding="utf-8").splitlines():
        assert isinstance(json.loads(line), dict)

    # Filesystem errors are captured and surfaced instead of silently swallowed.
    dir_log = ActivityLog(tmp_path / "is_a_dir")
    dir_log.path.mkdir()
    dir_log.write(category="system", event="fail.write", message="boom")
    assert dir_log.settings()["write_error"] is not None
    cleared = dir_log.clear()
    assert cleared["write_error"] is not None
    assert dir_log.read()["write_error"] is not None


def test_log_settings_endpoints_persist_and_trim(admin, settings):
    cfg = admin.get("/api/v1/logs/settings")
    assert cfg.status_code == 200
    assert cfg.json()["max_mb"] == 0
    assert cfg.json()["max_bytes"] == 0

    for bad_payload in (
        {"max_mb": -1},
        {"max_mb": 10241},
        {"max_mb": True},
        {"max_mb": 1.5},
        {"max_mb": "5"},
        {"max_mb": 1, "extra": 2},
    ):
        assert admin.put("/api/v1/logs/settings", json=bad_payload).status_code == 422

    # Write > 1 MB of real entries, then enable a 1 MB limit and confirm immediate trim.
    activity = admin.app.state.activity_log
    chunk = "a" * 950
    for idx in range(1300):
        activity.write(category="system", event=f"fill.{idx}", message=chunk)
    assert settings.log_file.stat().st_size > BYTES_PER_MB

    updated = admin.put("/api/v1/logs/settings", json={"max_mb": 1})
    assert updated.status_code == 200
    body = updated.json()
    assert body["max_mb"] == 1
    assert body["max_bytes"] == BYTES_PER_MB
    assert body["size_bytes"] <= BYTES_PER_MB
    assert settings.log_file.stat().st_size <= BYTES_PER_MB

    audit_rows = admin.get("/api/v1/audit").json()
    assert any(row["operation"] == "mcp.logs.settings" for row in audit_rows)
    logs_resp = admin.get("/api/v1/logs", params={"limit": 50}).json()
    assert logs_resp["max_mb"] == 1
    assert logs_resp["max_bytes"] == BYTES_PER_MB
    assert any(entry["event"] == "logs.settings" for entry in logs_resp["entries"])

    reset = admin.put("/api/v1/logs/settings", json={"max_mb": 0})
    assert reset.status_code == 200
    assert reset.json()["max_mb"] == 0
    assert reset.json()["max_bytes"] == 0

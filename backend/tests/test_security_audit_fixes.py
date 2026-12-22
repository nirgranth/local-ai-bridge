"""Regression tests for security audit findings and bug fixes."""

import asyncio
import json
import socket
import ssl
import time
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

import httpx
import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from local_ai_bridge.activity_log import ActivityLog
from local_ai_bridge.main import create_app
from local_ai_bridge.mcp_server import cli_policy, desktop
from local_ai_bridge.mcp_server.approvals import Approvals
from local_ai_bridge.mcp_server.permissions import fixed_drives
from local_ai_bridge.middleware import LocalGuard
from local_ai_bridge.security import read_token
from test_web_mcp import CLIENTS, ORIGIN, RPC, add, authorize, share


def test_read_only_cli_blocks_unc_and_sensitive_providers():
    for blocked in (
        r"Get-Content \\attacker.example\share\secret.txt",
        r"dir //attacker.example/share",
        r"Get-Item FileSystem::\\attacker.example\c$\file.txt",
        r"Get-ChildItem Cert:\LocalMachine\My",
        r"Get-Item HKLM:\SOFTWARE\Microsoft",
        r"Get-Content HKCU:\Software\Demo",
        r"Get-Content Registry::HKEY_LOCAL_MACHINE\SOFTWARE",
        r"Get-Item WSMan:\localhost",
        r"Get-Content Function:\prompt",
        r"Get-Content Variable:\PWD",
        "Get-Content https://attacker.example/file",
        r"Get-Content -Path:\\attacker.example\share\secret.txt",
        r"Get-Content -LiteralPath:HKLM:\SOFTWARE",
        "Get-ChildItem \u2013Path:Cert:\\LocalMachine\\My",
        r"Get-ChildItem .,\\attacker.example\share",
        r"Get-Item .,HKLM:\SOFTWARE",
        r"Get-ChildItem Microsoft.PowerShell.Security\Certificate::CurrentUser\My",
        "Get-Service -ComputerName remote-pc",
        "Get-Service -com remote-pc",
        "Get-Service -co remote-pc",
        "Get-Service -co:remote-pc",
        "Get-Process \u2014co remote-pc",
        "Get-Service -com:remote-pc",
        "Get-Process -comp remote-pc",
        "Get-Service -cn remote-pc",
        "Get-NetIPAddress -CimSession remote-pc",
        "Get-NetAdapter -s remote-pc",
        "Get-NetAdapter -se:remote-pc",
        "Get-Volume -se remote-pc",
        "Get-Disk -ses remote-pc",
        "Get-Disk -ci remote-pc",
        "Get-Volume -cim:remote-pc",
        "systeminfo /s remote-pc",
        "systeminfo -s remote-pc",
        r"Get-Command .\evil.ps1 -Syntax",
        r"Get-Command .\evil.ps1 -ShowCommandInfo",
        r"Get-Command .\evil.ps1 -ArgumentList a",
        "Get-Command -Module NetTCPIP",
    ):
        assert cli_policy.is_read_only_command(blocked) is False, blocked
    assert cli_policy.is_read_only_command("Get-Content Env:PSModulePath") is True
    assert cli_policy.is_read_only_command("Get-Content main.py") is True
    assert cli_policy.is_read_only_command("Get-ChildItem -s") is True
    assert cli_policy.is_read_only_command("systeminfo") is True
    assert cli_policy.is_read_only_command("systeminfo /fo list /nh") is True


def test_regex_validation_blocks_adjacent_and_wildcard_chain_redos():
    for bad in (
        r".*.*.*.*.*!",
        r"a+a+a+!",
        r"\w*\w*\w*!",
        r".*a.*b.*c!",
    ):
        with pytest.raises(ValueError, match="unsafe"):
            cli_policy.validate_regex(bad)
    for rule in cli_policy.DEFAULT_CLI_RULES:
        cli_policy.validate_regex(rule["pattern"])
    cli_policy.validate_regex(r"^git\s+status(\s+[a-z0-9_-]+)?$")


def test_browser_origin_and_dns_pinning_block_ssrf_and_rebinding(monkeypatch):
    for bad_url in (
        "https://127.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/",
        "https://172.16.0.1/",
        "https://192.168.1.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://localhost/admin",
        "https://printer.local/",
        "https://metadata.internal/",
        "https://example.org./docs",
    ):
        with pytest.raises(PermissionError):
            desktop.origin(bad_url)

    assert desktop.origin("http://127.0.0.1:8080/app") == ("http", "127.0.0.1", 8080)
    assert desktop.origin("https://example.org/docs") == ("https", "example.org", 443)

    def fake_private_dns(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_private_dns)
    with pytest.raises(PermissionError):
        desktop._pin_public_host("https", "rebind.example.org", 443)

    def fake_public_dns(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_public_dns)
    assert desktop._pin_public_host("https", "example.org", 443) == [
        "--host-resolver-rules=MAP example.org 93.184.216.34,MAP * ~NOTFOUND"
    ]
    assert desktop._pin_public_host("https", "93.184.216.34", 443) == [
        "--host-resolver-rules=MAP * ~NOTFOUND"
    ]


def test_public_tunnel_separates_auth_and_unauth_rate_limits(admin, tmp_path, public_edge):
    proj = tmp_path / "proj"
    proj.mkdir()
    wid = admin.post("/api/v1/workspaces", json={"root": str(proj)}).json()["id"]
    pair = add(admin, {"label": "RL", "workspace_ids": [wid]})
    with share(admin, public_edge, rate_limit=10) as http:
        pin = admin.post(f"{CLIENTS}/{pair['id']}/setup").json()["pairing_code"]
        form = authorize(http, pair, pin)
        tokens = http.post("/token", data=form).json()

        # Exhaust unauthenticated rate limit; authorized /mcp must remain unaffected.
        for _ in range(10):
            http.get("/nonexistent")
        assert http.get("/nonexistent").status_code == 429

        # Even while probe is active, non-metadata endpoints stay rate-limited.
        public = admin.app.state.web_mcp.public
        public.oauth.start_probe()
        try:
            assert http.get("/nonexistent").status_code == 429
            assert http.get("/.well-known/oauth-protected-resource/mcp").status_code == 200
        finally:
            public.oauth.clear_probe()

        res = http.post(
            "/mcp",
            json=RPC,
            headers={"Authorization": "Bearer " + tokens["access_token"]},
        )
        assert res.status_code == 200


def test_oauth_pending_ip_cap_and_consent_lockout(admin, tmp_path, public_edge):
    proj = tmp_path / "proj_oauth"
    proj.mkdir()
    wid = admin.post("/api/v1/workspaces", json={"root": str(proj)}).json()["id"]
    pair = add(admin, {"label": "Lockout", "workspace_ids": [wid]})
    params = {
        "client_id": pair["client_id"],
        "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/example",
        "response_type": "code",
        "state": "opaque",
        "code_challenge": "V" * 43,
        "code_challenge_method": "S256",
        "resource": ORIGIN + "/mcp",
    }
    with share(admin, public_edge) as http:
        # Repeated /authorize requests from the loopback proxy IP never lock out new users.
        for _ in range(20):
            assert http.get("/authorize", params=params).status_code == 200

        page = http.get("/authorize", params=params)
        assert page.status_code == 200
        cookie = page.headers["set-cookie"].split(";")[0]
        headers = {"Cookie": cookie, "Origin": ORIGIN}
        pin = admin.post(f"{CLIENTS}/{pair['id']}/setup").json()["pairing_code"]

        # 5 bad attempts invalidate the pending session cookie.
        for _ in range(5):
            assert http.post("/consent", headers=headers, data={"pair": "wrong"}).status_code == 403
        assert http.post("/consent", headers=headers, data={"pair": pin}).status_code == 400


def test_remote_rate_limit_separation_and_stateless_session_expiry(settings, tmp_path):
    tls = rsa.generate_private_key(65537, 2048)
    signer = rsa.generate_private_key(65537, 2048)
    pem = ser.Encoding.PEM
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(tls.public_key())
        .serial_number(9)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False
        )
        .sign(tls, hashes.SHA256())
    )
    public = tmp_path / "verify_s6.pem"
    public.write_bytes(signer.public_key().public_bytes(pem, ser.PublicFormat.SubjectPublicKeyInfo))
    chain = tmp_path / "chain_s6.pem"
    chain.write_bytes(cert.public_bytes(pem))
    key = tmp_path / "tls_s6.key"
    key.write_bytes(tls.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    proj = tmp_path / "proj_s6"
    proj.mkdir()

    with TestClient(create_app(settings), base_url="http://localhost") as admin:
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        wid = admin.post("/api/v1/workspaces", json={"root": str(proj), "read_only": False}).json()[
            "id"
        ]
        client = admin.post(
            "/api/v1/mcp/remote-identities",
            json={
                "label": "RemoteS6",
                "workspace_ids": [wid],
                "tier_workspaces": "read_write",
                "write_mode": "ask",
            },
        ).json()

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    issuer = "https://identity.example.org"
    config = tmp_path / "remote_s6.json"
    config.write_text(
        json.dumps(
            {
                "issuer": issuer,
                "port": port,
                "rate_limit": 2,
                "resource": url + "/mcp",
                "tls_certificate": str(chain),
                "tls_private_key": str(key),
                "signing_public_key": str(public),
                "bindings": [
                    {"subject": "alice", "client_id": "test-app", "mcp_client_id": client["id"]}
                ],
            }
        )
    )
    settings.mcp_tls_config = config
    ctx = ssl.create_default_context(cafile=str(chain))

    def make_jwt(jti: str):
        return jwt.encode(
            {
                "sub": "alice",
                "iss": issuer,
                "aud": url + "/mcp",
                "exp": int(now.timestamp()) + 120,
                "iat": int(now.timestamp()),
                "client_id": "test-app",
                "scope": "mcp:tools",
                "jti": jti,
            },
            signer,
            algorithm="RS256",
            headers={"typ": "at+jwt"},
        )

    with (
        TestClient(create_app(settings), base_url="http://localhost") as admin,
        httpx.Client(base_url=url, verify=ctx, trust_env=False) as http,
    ):
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        # Exhaust unauthenticated rate limit; authorized caller with valid JWT still succeeds.
        for _ in range(3):
            http.get("/.well-known/oauth-protected-resource/mcp")
        assert http.get("/.well-known/oauth-protected-resource/mcp").status_code == 429

        tok1 = make_jwt("jti-1")
        tok2 = make_jwt("jti-2")
        h1 = {"Authorization": "Bearer " + tok1, "Accept": "application/json, text/event-stream"}
        h2 = {"Authorization": "Bearer " + tok2, "Accept": "application/json, text/event-stream"}

        call = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"workspace_id": wid, "path": "a.txt", "content": "hi"},
            },
        }
        r1 = http.post("/mcp", headers=h1, json=call).json()["result"]["structuredContent"]
        assert r1["status"] == "pending"
        admin.post(f"/api/v1/mcp/approvals/{r1['approval_id']}", json={"decision": "session"})

        # A distinct JWT (jti-2) does not inherit jti-1's stateless session grant.
        r2 = http.post("/mcp", headers=h2, json=call).json()["result"]["structuredContent"]
        assert r2["status"] == "pending"


def test_approvals_session_expiry():
    approvals = Approvals()
    approvals.grant_session("c1", "s1", "write", expires_at=time.time() - 1)
    assert approvals.has_session_grant("c1", "s1", "write") is False
    approvals.grant_session("c1", "s2", "write", expires_at=time.time() + 60)
    assert approvals.has_session_grant("c1", "s2", "write") is True


def test_activity_log_chunked_trim_and_read(tmp_path):
    log_path = tmp_path / "bridge.log"
    log = ActivityLog(log_path, max_bytes=120 * 1024)
    for i in range(900):
        log.write(category="system", event="chunk.test", message=f"entry-{i}-" + "x" * 160)
    assert log_path.stat().st_size <= 120 * 1024
    data = log.read(limit=50)
    assert data["total_lines"] > 0 and len(data["entries"]) == 50


def test_local_guard_rejects_websocket_upgrades():
    called = False

    async def inner(_scope, _receive, _send):
        nonlocal called
        called = True

    guard = LocalGuard(inner, limit=10)
    sent = []

    async def send(msg):
        sent.append(msg)

    class DummyApp:
        class state:
            admin_token = b"lab_admin_" + b"x" * 43
            activity_log = None

    scope = {"type": "websocket", "path": "/ws", "headers": [], "app": DummyApp()}
    asyncio.run(guard(scope, lambda: None, send))
    assert not called
    assert sent == [{"type": "websocket.close", "code": 1008}]


def test_full_pc_read_only_allows_read_only_cli_and_existing_mkdir_refused(admin, tmp_path):
    proj = tmp_path / "proj_b2"
    proj.mkdir()
    (proj / "existing_dir").mkdir()
    wid = admin.post("/api/v1/workspaces", json={"root": str(proj), "read_only": False}).json()[
        "id"
    ]
    service = admin.app.state.web_mcp.service

    # Existing directory refused immediately without queuing an approval ticket.
    cid = admin.post(
        "/api/v1/mcp/remote-identities",
        json={
            "label": "MkdirClient",
            "workspace_ids": [wid],
            "write_mode": "ask",
            "tier_workspaces": "read_write",
        },
    ).json()["id"]
    res = service._call(
        cid,
        "create_directory",
        {"workspace_id": wid, "path": "existing_dir"},
        "mcp:mk",
        True,
    )
    assert getattr(res, "isError", False) is True
    assert admin.get("/api/v1/mcp/approvals").json() == []

    # Read-only Full PC client with read_only CLI + browser enabled still exposes them.
    drive_wid = next(d_id for d_id, drive in fixed_drives() if drive == proj.anchor.upper())
    ro_cid = admin.post(
        "/api/v1/mcp/remote-identities",
        json={
            "label": "FullPcReadOnlyCli",
            "workspace_ids": [],
            "tier_user_files": "read",
            "normal_cli_tier": "read_only",
            "command_mode": "allow_forever",
            "browser_mode": "allow_forever",
        },
    ).json()["id"]
    tool_names = {t.name for t in service._list(ro_cid)}
    assert {"run_powershell", "browser_task", "run_command"} <= tool_names
    ps = service._call(
        ro_cid,
        "run_powershell",
        {"workspace_id": drive_wid, "path": ".", "command": "Write-Output ok"},
        "mcp:ro",
        True,
    )
    assert isinstance(ps, dict) and ps["stdout"].strip() == "ok"


def test_admin_helper_hardening_and_uac_modes(admin, tmp_path):
    from local_ai_bridge.mcp_server import admin_helper

    # Source checkouts are ineligible for Highest Scheduled Task; Portable mode stays available.
    eligible, _, reason = admin_helper.task_eligibility()
    assert eligible is False and "not a source venv" in (reason or "")
    assert admin_helper.FILE_FLAG_FIRST_PIPE_INSTANCE == 0x00080000
    assert admin.get("/api/v1/system/uac").json()["mode"] == "portable"
    assert admin.put("/api/v1/system/uac", json={"mode": "task"}).status_code == 409
    assert admin.post("/api/v1/system/uac/task").status_code == 409


def test_prune_sessions_removes_reaped_mcp_sessions(admin):
    service = admin.app.state.web_mcp.service
    with service._session_lock:
        service.session_owners["dead-sid"] = ("c1", "web_mcp")
    snapshot = service._prune_candidates()
    assert snapshot is not None
    # Simulate a new session opening concurrently after the snapshot was taken.
    with service._session_lock:
        service.session_owners["new-sid"] = ("c1", "web_mcp")
    service.approvals.grant_session("c1", "mcp:dead-sid", "write")
    service.approvals.grant_session("c1", "mcp:new-sid", "write")
    service._prune_sessions(*snapshot)
    with service._session_lock:
        assert "dead-sid" not in service.session_owners
        assert "new-sid" in service.session_owners
    assert not service.approvals.has_session_grant("c1", "mcp:dead-sid", "write")
    assert service.approvals.has_session_grant("c1", "mcp:new-sid", "write")

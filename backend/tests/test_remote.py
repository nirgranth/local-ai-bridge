import json
import socket
import ssl
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from local_ai_bridge.main import create_app
from local_ai_bridge.remote import RemoteSettings
from local_ai_bridge.security import read_token


def test_https_resource(settings, tmp_path):
    # Real local TLS, separate temporary signing and server keys. No external services.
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
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False
        )
        .sign(tls, hashes.SHA256())
    )
    public = tmp_path / "verify.pem"
    public.write_bytes(signer.public_key().public_bytes(pem, ser.PublicFormat.SubjectPublicKeyInfo))
    chain = tmp_path / "chain.pem"
    chain.write_bytes(cert.public_bytes(pem))
    key = tmp_path / "tls.key"
    key.write_bytes(tls.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    project = tmp_path / "project"
    project.mkdir()
    with TestClient(create_app(settings), base_url="http://localhost") as admin:
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        wid = admin.post("/api/v1/workspaces", json={"root": str(project)}).json()["id"]
        client = admin.post(
            "/api/v1/mcp/remote-identities", json={"label": "Remote", "workspace_ids": [wid]}
        ).json()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    issuer = "https://identity.example.org"
    config = tmp_path / "remote.json"
    config.write_text(
        json.dumps(
            {
                "issuer": issuer,
                "port": port,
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

    def token(**changes):
        claims = {
            "sub": "alice",
            "iss": issuer,
            "aud": url + "/mcp",
            "exp": int(now.timestamp()) + 120,
            "iat": int(now.timestamp()),
            "client_id": "test-app",
            "scope": "mcp:tools",
            "jti": "test",
        }
        return jwt.encode(
            {**claims, **changes}, signer, algorithm="RS256", headers={"typ": "at+jwt"}
        )

    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    with (
        TestClient(create_app(settings), base_url="http://localhost") as admin,
        httpx.Client(base_url=url, verify=ctx, trust_env=False) as http,
    ):
        assert (
            http.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == url + "/mcp"
        )
        assert http.get("/api/v1/status").status_code == 404
        assert http.get("/v1/models").status_code == 404
        assert "resource_metadata" in http.post("/mcp").headers["www-authenticate"]
        for invalid in (
            "lab_mcp_" + "x" * 43,
            token(sub="bob"),
            token(scope="read"),
            token(exp=0),
            token(iss="https://bad.example"),
            token(aud="elsewhere"),
            token(client_id="other"),
        ):
            assert (
                http.post("/mcp", headers={"Authorization": "Bearer " + invalid}).status_code == 401
            )
        http.headers.update(
            {"Authorization": "Bearer " + token(), "Accept": "application/json, text/event-stream"}
        )
        assert len(http.post("/mcp", json=rpc).json()["result"]["tools"]) == 8
        assert "api_key" not in client
        assert admin.post("/mcp", json=rpc).status_code == 404
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        assert admin.delete("/api/v1/mcp/clients/" + client["id"]).status_code == 204
        assert http.post("/mcp", json=rpc).status_code == 401


def test_remote_rate_limit_default_and_enforcement(settings, tmp_path):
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
        .serial_number(2)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False
        )
        .sign(tls, hashes.SHA256())
    )
    public = tmp_path / "verify_rl.pem"
    public.write_bytes(signer.public_key().public_bytes(pem, ser.PublicFormat.SubjectPublicKeyInfo))
    chain = tmp_path / "chain_rl.pem"
    chain.write_bytes(cert.public_bytes(pem))
    key = tmp_path / "tls_rl.key"
    key.write_bytes(tls.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    project = tmp_path / "proj_rl"
    project.mkdir()
    with TestClient(create_app(settings), base_url="http://localhost") as admin:
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        wid = admin.post("/api/v1/workspaces", json={"root": str(project)}).json()["id"]
        client = admin.post(
            "/api/v1/mcp/remote-identities", json={"label": "RateLimited", "workspace_ids": [wid]}
        ).json()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"https://127.0.0.1:{port}"
    raw_cfg = {
        "issuer": "https://identity.example.org",
        "port": port,
        "resource": url + "/mcp",
        "tls_certificate": str(chain),
        "tls_private_key": str(key),
        "signing_public_key": str(public),
        "bindings": [{"subject": "alice", "client_id": "test-app", "mcp_client_id": client["id"]}],
    }
    assert RemoteSettings.model_validate(raw_cfg).rate_limit == 0
    config = tmp_path / "remote_rl.json"
    config.write_text(json.dumps({**raw_cfg, "rate_limit": 2}), encoding="utf-8")
    settings.mcp_tls_config = config
    ctx = ssl.create_default_context(cafile=str(chain))
    with (
        TestClient(create_app(settings), base_url="http://localhost") as admin,
        httpx.Client(base_url=url, verify=ctx, trust_env=False) as http,
    ):
        assert http.get("/.well-known/oauth-protected-resource/mcp").status_code == 200
        assert http.get("/.well-known/oauth-protected-resource/mcp").status_code == 200
        throttled = http.get("/.well-known/oauth-protected-resource/mcp")
        assert throttled.status_code == 429
        assert throttled.headers["retry-after"] == "60"
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        logs = admin.get("/api/v1/logs", params={"category": "security"}).json()
        assert any(entry["event"] == "remote.rate_limited" for entry in logs["entries"])

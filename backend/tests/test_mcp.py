import _winapi
import asyncio
import base64
import hashlib
import html
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import pywintypes
import uvicorn
import win32con
import win32file
import win32pipe
import win32security
from fastapi.testclient import TestClient
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from local_ai_bridge.database import connect
from local_ai_bridge.main import create_app
from local_ai_bridge.mcp_server import admin_helper, desktop
from local_ai_bridge.mcp_server.permissions import MAX_FILE, fixed_drives, lock_directory
from local_ai_bridge.security import read_token

WORKSPACES = "/api/v1/workspaces"
WEB_API = "/api/v1/web-mcp"
WEB_CLIENTS = WEB_API + "/clients"
MCP_CLIENTS = "/api/v1/mcp/clients"
APPROVALS = "/api/v1/mcp/approvals"
ORIGIN = "https://bridge.example.test"
CALLBACK = "https://oauth-redirect.googleusercontent.com/r/example"
VERIFIER = "V" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
)


def start_tunnel(admin, public_edge):
    started = public_edge.start(admin)
    assert started.status_code == 200, started.text
    return public_edge.upstream_client()


@contextmanager
def running_helper(data_dir):
    """Connect the app to the real named-pipe helper, at this process's own privilege level.

    Only the elevation prompt is left out: an unattended test cannot approve it.
    """
    bridge = desktop._BRIDGE
    bridge.pipe_name, bridge.token = admin_helper.write_handoff(data_dir)
    helper = threading.Thread(target=admin_helper.serve_handoff, args=(data_dir,), daemon=True)
    helper.start()
    wait_for_pipe(bridge.pipe_name)
    try:
        yield bridge
    finally:
        bridge.stop()
        helper.join(5)
    assert not helper.is_alive()


def wait_for_pipe(pipe_name):
    deadline = time.monotonic() + 10
    while True:
        try:
            return win32pipe.WaitNamedPipe(pipe_name, 500)
        except pywintypes.error:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.02)


def open_pipe(pipe_name):
    wait_for_pipe(pipe_name)
    return win32file.CreateFile(
        pipe_name,
        win32con.GENERIC_READ | win32con.GENERIC_WRITE,
        0,
        None,
        win32con.OPEN_EXISTING,
        0,
        None,
    )


def mint_token(admin, edge_http, pair):
    pin = admin.post(f"{WEB_CLIENTS}/{pair['id']}/setup").json()["pairing_code"]
    page = edge_http.get(
        "/authorize",
        params={
            "client_id": pair["client_id"],
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "state": "opaque",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "resource": ORIGIN + "/mcp",
        },
    )
    assert page.status_code == 200
    cookie = page.headers["set-cookie"].split(";")[0]
    res = edge_http.post(
        "/consent", headers={"Cookie": cookie, "Origin": ORIGIN}, data={"pair": pin}
    )
    assert res.status_code == 200
    location = html.unescape(res.text.split('href="')[1].split('"')[0])
    code = parse_qs(urlsplit(location).query)["code"][0]
    tokens = edge_http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": VERIFIER,
            "client_id": pair["client_id"],
            "client_secret": pair["client_secret"],
            "redirect_uri": CALLBACK,
        },
    )
    assert tokens.status_code == 200, tokens.text
    return tokens.json()["access_token"]


class Peer:
    def __init__(self, admin, edge_http, wid, label="editor", **policy):
        self.admin = admin
        self.edge = edge_http
        self.wid = wid
        payload = {"label": label, "workspace_ids": [wid] if wid else [], **policy}
        response = admin.post(WEB_CLIENTS, json=payload)
        assert response.status_code == 201, response.text
        self.pair = response.json()
        self.id = self.pair["id"]
        if not admin.app.state.web_mcp.running:
            raise AssertionError("Tunnel must be running")
        self.token = mint_token(admin, edge_http, self.pair)
        self.headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/json, text/event-stream",
        }

    def rpc(self, method="tools/list", extra_headers=None, **params):
        headers = {**self.headers, **(extra_headers or {})}
        return self.edge.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        )

    def call(self, name, extra_headers=None, **kwargs):
        if name not in ("list_workspaces", "request_feature", "report_bug"):
            kwargs.setdefault("workspace_id", self.wid)
        resp = self.rpc("tools/call", extra_headers=extra_headers, name=name, arguments=kwargs)
        result = resp.json()["result"]
        return None if result["isError"] else result["structuredContent"]

    def decide(self, result, decision="once"):
        assert result["status"] == "pending"
        return self.admin.post(f"{APPROVALS}/{result['approval_id']}", json={"decision": decision})


@pytest.fixture
def root(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "main.py").write_bytes(b"one\ntwo\n")
    return folder


@pytest.fixture
def tunnel_ctx(admin, root, public_edge):
    workspace = admin.post(WORKSPACES, json={"root": str(root), "read_only": False}).json()
    seed = admin.post(
        WEB_CLIENTS, json={"label": "seed", "workspace_ids": [workspace["id"]]}
    ).json()
    edge_http = start_tunnel(admin, public_edge)
    yield admin, edge_http, workspace["id"], seed
    edge_http.close()


@pytest.fixture
def editor(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    return Peer(
        admin,
        edge_http,
        wid,
        label="editor",
        write_mode="ask",
        command_mode="ask",
        normal_cli_tier="read_only",
    )


def test_sdk_handshake_and_stateful_session_grants(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(admin, edge_http, wid, label="sdk", write_mode="ask")

    async def use_sdk():
        headers = {
            "Host": ORIGIN[8:],
            "X-Forwarded-Proto": "https",
            "Authorization": "Bearer " + peer.token,
        }
        mcp_url = str(edge_http.base_url).rstrip("/") + "/mcp"
        async with (
            httpx.AsyncClient(headers=headers) as http,
            streamable_http_client(mcp_url, http_client=http) as streams,
            ClientSession(*streams[:2]) as session_a,
        ):
            info = await session_a.initialize()
            assert info.serverInfo.name == "Local AI Bridge"
            names = {t.name for t in (await session_a.list_tools()).tools}
            assert "write_file" in names and "run_powershell" not in names
            first = (
                await session_a.call_tool(
                    "write_file", {"workspace_id": wid, "path": "a.txt", "content": "one"}
                )
            ).structuredContent
            assert first["status"] == "pending"
            assert (
                admin.post(
                    f"{APPROVALS}/{first['approval_id']}", json={"decision": "session"}
                ).status_code
                == 200
            )
            assert (
                await session_a.call_tool(
                    "write_file", {"workspace_id": wid, "path": "a.txt", "content": "one"}
                )
            ).structuredContent == {"status": "created"}
            assert (
                await session_a.call_tool(
                    "write_file", {"workspace_id": wid, "path": "b.txt", "content": "two"}
                )
            ).structuredContent == {"status": "created"}

            async with (
                httpx.AsyncClient(headers=headers) as http2,
                streamable_http_client(mcp_url, http_client=http2) as s2,
                ClientSession(*s2[:2]) as session_b,
            ):
                await session_b.initialize()
                other = (
                    await session_b.call_tool(
                        "write_file", {"workspace_id": wid, "path": "c.txt", "content": "three"}
                    )
                ).structuredContent
                assert other["status"] == "pending"

        clients_list = admin.get(MCP_CLIENTS).json()
        mine = next(c for c in clients_list if c["id"] == peer.id)
        assert mine["active_session_grants"] == []

    asyncio.run(asyncio.wait_for(use_sdk(), timeout=20))


def test_identity_boundaries_rotation_and_revocation(tunnel_ctx, settings):
    admin, edge_http, wid, seed = tunnel_ctx
    editor = Peer(
        admin,
        edge_http,
        wid,
        label="ed1",
        write_mode="ask",
        command_mode="ask",
        normal_cli_tier="read_only",
    )
    other = Peer(admin, edge_http, wid, label="other")
    assert admin.post("/v1/mcp", json={}).status_code == 404
    assert edge_http.post("/mcp", json={}).status_code == 401
    for path in (WORKSPACES, APPROVALS, MCP_CLIENTS):
        assert admin.get(path, headers=editor.headers).status_code == 401
    assert len(other.rpc().json()["result"]["tools"]) == 8
    assert other.call("delete_file", path="main.py") is None
    pending = editor.call("delete_file", path="main.py")
    assert pending["status"] == "pending"
    rotated = admin.post(f"{WEB_CLIENTS}/{editor.id}/rotate", json={})
    assert rotated.status_code == 200
    assert editor.rpc().status_code == 401
    assert editor.decide(pending).status_code == 404
    assert other.rpc().status_code == 200
    assert admin.delete(f"{MCP_CLIENTS}/{other.id}").status_code == 204
    assert other.rpc().status_code == 401
    assert admin.get(APPROVALS).json() == []
    admin.delete(f"{MCP_CLIENTS}/{seed['id']}")


def test_live_loopback_remote_oauth_and_stateless_session_fallback(settings, root):
    async def check():
        import ssl
        from datetime import UTC, datetime, timedelta
        from ipaddress import IPv4Address

        import jwt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric import rsa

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
                x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
                critical=False,
            )
            .sign(tls, hashes.SHA256())
        )
        pub = root.parent / "pub.pem"
        pub.write_bytes(
            signer.public_key().public_bytes(pem, ser.PublicFormat.SubjectPublicKeyInfo)
        )
        chain = root.parent / "chain.pem"
        chain.write_bytes(cert.public_bytes(pem))
        key = root.parent / "tls.key"
        key.write_bytes(tls.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))

        with socket.socket() as sock, socket.socket() as rsock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            rsock.bind(("127.0.0.1", 0))
            rport = rsock.getsockname()[1]
            rsock.close()

            url = f"https://127.0.0.1:{rport}"
            cfg = root.parent / "remote.json"
            settings.mcp_tls_config = None
            with TestClient(create_app(settings), base_url="http://localhost") as tmp_admin:
                tmp_admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
                wid = tmp_admin.post(
                    WORKSPACES, json={"root": str(root), "read_only": False}
                ).json()["id"]
                ident = tmp_admin.post(
                    "/api/v1/mcp/remote-identities",
                    json={"label": "Remote", "workspace_ids": [wid], "write_mode": "ask"},
                ).json()

            cfg.write_text(
                __import__("json").dumps(
                    {
                        "issuer": "https://issuer.example.org",
                        "port": rport,
                        "resource": url + "/mcp",
                        "tls_certificate": str(chain),
                        "tls_private_key": str(key),
                        "signing_public_key": str(pub),
                        "bindings": [
                            {"subject": "alice", "client_id": "app1", "mcp_client_id": ident["id"]}
                        ],
                    }
                )
            )
            settings.mcp_tls_config = cfg
            settings.port = port
            server = uvicorn.Server(
                uvicorn.Config(
                    create_app(settings), log_config=None, ws="none", proxy_headers=False
                )
            )
            task = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                while not server.started:
                    await asyncio.sleep(0.05)
                tok = jwt.encode(
                    {
                        "sub": "alice",
                        "iss": "https://issuer.example.org",
                        "aud": url + "/mcp",
                        "exp": int(now.timestamp()) + 300,
                        "iat": int(now.timestamp()),
                        "client_id": "app1",
                        "scope": "mcp:tools",
                        "jti": "j1",
                    },
                    signer,
                    algorithm="RS256",
                    headers={"typ": "at+jwt"},
                )
                ctx = ssl.create_default_context(cafile=str(chain))
                headers = {"Authorization": "Bearer " + tok}
                async with (
                    httpx.AsyncClient(headers=headers, verify=ctx, trust_env=False) as http,
                    streamable_http_client(url + "/mcp", http_client=http) as streams,
                    ClientSession(*streams[:2]) as session,
                ):
                    await session.initialize()
                    result = await session.call_tool(
                        "read_file", {"workspace_id": wid, "path": "main.py"}
                    )
                    assert result.structuredContent == {"content": "one\ntwo\n"}
            finally:
                server.should_exit = True
                await task

    asyncio.run(asyncio.wait_for(check(), timeout=20))


def test_forever_grant_persists_across_restart(settings, root, public_edge):
    with TestClient(create_app(settings), base_url="http://127.0.0.1:8787") as admin:
        admin.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        wid = admin.post(WORKSPACES, json={"root": str(root), "read_only": False}).json()["id"]
        pair = admin.post(
            WEB_CLIENTS,
            json={"label": "persist", "workspace_ids": [wid], "write_mode": "ask"},
        ).json()
        edge = start_tunnel(admin, public_edge)
        try:
            token = mint_token(admin, edge, pair)
            headers = {
                "Authorization": "Bearer " + token,
                "Accept": "application/json, text/event-stream",
            }
            pending = edge.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "write_file",
                        "arguments": {"workspace_id": wid, "path": "new.txt", "content": "hello"},
                    },
                },
            ).json()["result"]["structuredContent"]
            assert (
                admin.post(
                    f"{APPROVALS}/{pending['approval_id']}", json={"decision": "forever"}
                ).status_code
                == 200
            )
            created = edge.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "write_file",
                        "arguments": {"workspace_id": wid, "path": "new.txt", "content": "hello"},
                    },
                },
            ).json()["result"]["structuredContent"]
            assert created == {"status": "created"}
        finally:
            edge.close()

    with TestClient(create_app(settings), base_url="http://127.0.0.1:8787") as admin2:
        admin2.headers["Authorization"] = "Bearer " + read_token(settings.token_file)
        edge2 = start_tunnel(admin2, public_edge)
        try:
            client_row = next(c for c in admin2.get(MCP_CLIENTS).json() if c["label"] == "persist")
            assert client_row["write_mode"] == "allow_forever"
            with connect(settings.database) as db:
                db.execute("DELETE FROM web_sessions WHERE mcp_id=?", (client_row["id"],))
            peer2_token = mint_token(
                admin2,
                edge2,
                admin2.post(f"{WEB_CLIENTS}/{client_row['id']}/setup").json()
                | {"id": client_row["id"]},
            )
            headers = {
                "Authorization": "Bearer " + peer2_token,
                "Accept": "application/json, text/event-stream",
            }
            res = edge2.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "write_file",
                        "arguments": {
                            "workspace_id": wid,
                            "path": "second.txt",
                            "content": "no-prompt",
                        },
                    },
                },
            ).json()["result"]
            assert res["structuredContent"] == {"status": "created"}
        finally:
            edge2.close()


def test_stateless_session_grant_fallback_and_clear(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(admin, edge_http, wid, label="stateless", write_mode="ask")
    pending = peer.call("write_file", path="f1.txt", content="a")
    assert peer.decide(pending, decision="session").status_code == 200
    assert peer.call("write_file", path="f1.txt", content="a") == {"status": "created"}
    assert peer.call("write_file", path="f2.txt", content="b") == {"status": "created"}
    assert admin.delete(f"{MCP_CLIENTS}/{peer.id}/session-grants").status_code == 204
    assert peer.call("write_file", path="f3.txt", content="c")["status"] == "pending"


def test_clear_session_grants_purges_approved_ticket_before_retry(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(admin, edge_http, wid, label="clear-approved", write_mode="ask")
    pending = peer.call("write_file", path="unretried.txt", content="x")
    assert pending["status"] == "pending"
    assert peer.decide(pending, decision="session").status_code == 200
    # Clear session grants BEFORE retrying the exact approved action.
    assert admin.delete(f"{MCP_CLIENTS}/{peer.id}/session-grants").status_code == 204
    retried = peer.call("write_file", path="unretried.txt", content="x")
    assert retried["status"] == "pending"
    assert retried["approval_id"] != pending["approval_id"]


def test_register_policy_and_tier_workspaces(tunnel_ctx, root, settings):
    admin, edge_http, wid, _ = tunnel_ctx
    for path in [
        root.anchor,
        str(root.parent),
        str(Path.home()),
        "relative",
        str(settings.data_dir),
        str(root / "missing"),
        r"\\server\share\project",
    ]:
        assert admin.post(WORKSPACES, json={"root": path}).status_code == 422
    ro_dir = root.parent / "readonly"
    ro_dir.mkdir()
    ro_wid = admin.post(WORKSPACES, json={"root": str(ro_dir)}).json()["id"]
    peer = Peer(
        admin,
        edge_http,
        ro_wid,
        label="ro",
        write_mode="ask",
        command_mode="ask",
        normal_cli_tier="read_only",
    )
    assert peer.call("delete_file", path="main.py", workspace_id=ro_wid) is None
    assert peer.call("run_command", command="ver", workspace_id=ro_wid) is None

    no_ws = Peer(
        admin,
        edge_http,
        wid,
        label="none_ws",
        tier_workspaces="none",
        tier_user_files="read",
    )
    assert no_ws.call("read_file", path="main.py") is None
    admin.put(
        f"{MCP_CLIENTS}/{no_ws.id}/permissions",
        json={"workspace_ids": [wid], "tier_workspaces": "read"},
    ).raise_for_status()
    assert no_ws.call("read_file", path="main.py") == {"content": "one\ntwo\n"}
    assert no_ws.call("write_file", path="main.py", content="x") is None

    assert admin.delete(f"{WORKSPACES}/{wid}").status_code == 204
    assert peer.call("list_directory", workspace_id=wid) is None


def test_reads_and_filtered_search(editor, root):
    (root / "src").mkdir()
    (root / "src" / "code.py").write_bytes(b"visible")
    for hidden in [
        ".env",
        ".env.dev",
        "id_rsa",
        "login.pem",
        "user.pfx",
        "credentials.json",
        "custom",
    ]:
        (root / hidden).write_bytes(b"no")
    (root / ".ssh").mkdir()
    (root / ".ssh" / "config").write_bytes(b"no")
    editor.admin.patch(
        f"{WORKSPACES}/{editor.wid}", json={"read_only": True, "exclusions": ["CUSTOM"]}
    ).raise_for_status()
    assert editor.call("read_file", path=r"src\code.py") == {"content": "visible"}
    assert editor.call("read_file", path="custom") is None
    assert {e["name"] for e in editor.call("list_directory")["entries"]} == {"main.py", "src"}
    assert editor.call("search_files", query="CODE")["matches"] == ["src/code.py"]
    assert editor.call("get_project_summary")["extensions"] == {".py": 2}


def test_windows_boundaries_and_limits(editor, root):
    outside = root.parent / "outside"
    outside.mkdir()
    (outside / "file.txt").write_bytes(b"outside")
    (root / "linked").hardlink_to(outside / "file.txt")
    _winapi.CreateJunction(str(outside), str(root / "junction"))
    (root / "big").write_bytes(b"X" * (MAX_FILE + 1))
    (root / "disguised").write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----")
    (root / "binary").write_bytes(b"text\0")
    for path in [
        "../outside/file.txt",
        r"..\outside\file.txt",
        r"C:\Windows\system.ini",
        r"\\server\share",
        r"\\?\C:\file",
        "main.py:stream",
        "NUL",
        "COM1.txt",
        "main.py.",
        "main.py ",
        "MAIN~1.PY",
        "sub//name",
        "sub/../main.py",
        ".env",
        ".git/config",
        ".ssh/id_rsa",
        "AppData/Local/Browser",
        "browser/User Data",
        "linked",
        "junction/file.txt",
        "big",
        "binary",
        "disguised",
    ]:
        assert editor.call("read_file", path=path) is None
        assert editor.call("write_file", path=path, content="no") is None
    assert not editor.admin.get(APPROVALS).json()
    assert editor.call("list_directory", path="junction") is None
    assert (outside / "file.txt").read_bytes() == b"outside"


def test_root_replacement_and_lock(editor, root):
    with ExitStack() as stack:
        lock_directory(stack, root)
        with pytest.raises(OSError) as exc:
            root.rename(root.with_name("moved"))
        assert exc.value.winerror == 32
    root.rename(root.with_name("previous"))
    root.mkdir()
    (root / "main.py").write_bytes(b"different project")
    assert editor.call("read_file", path="main.py") is None


def test_parallel_clients_and_one_use_approval(tunnel_ctx, root):
    admin, edge_http, wid, _ = tunnel_ctx
    editor = Peer(
        admin,
        edge_http,
        wid,
        label="ed",
        write_mode="ask",
        command_mode="ask",
        normal_cli_tier="read_only",
    )
    other_root = root.parent / "other"
    other_root.mkdir()
    wid2 = admin.post(WORKSPACES, json={"root": str(other_root)}).json()["id"]
    reader = Peer(admin, edge_http, wid2, label="rd")
    with ThreadPoolExecutor(max_workers=4) as pool:
        callers = [reader, editor] * 4
        results = pool.map(lambda p: p.call("list_workspaces"), callers)
        for peer, result in zip(callers, results, strict=True):
            assert [w["id"] for w in result["workspaces"]] == [peer.wid]
        req = editor.call("run_command", command="ver")
        assert editor.decide(req).status_code == 200
        calls = list(pool.map(lambda p: p.call("run_command", command="ver"), [editor] * 2))
        assert sum("version" in r for r in calls) == 1
        assert sum(r.get("status") == "pending" for r in calls) == 1


def test_tool_edits_and_grep(editor, root):
    (root / ".env").write_text("one secret")
    assert editor.call("search_text", query="ONE")["matches"] == [
        {"path": "main.py", "line": 1, "preview": "one"}
    ]
    assert (
        editor.call("edit_file", path="main.py", old_text="o", new_text="test")["status"]
        == "conflict"
    )
    args = {"path": "main.py", "old_text": "one", "new_text": "zero"}
    proposal = editor.call("edit_file", **args)
    assert editor.admin.get(APPROVALS).json()[0]["content"] == "zero\ntwo\n"
    editor.decide(proposal)
    assert editor.call("edit_file", **args) == {"status": "updated"}
    assert (root / "main.py").read_bytes() == b"zero\ntwo\n"
    proposal = editor.call("create_directory", path="newdir")
    editor.decide(proposal)
    assert editor.call("create_directory", path="newdir") == {"status": "created"}
    assert (root / "newdir").is_dir()


def test_tiered_full_pc_and_bridge_self_protection(tunnel_ctx, root, settings):
    admin, edge_http, wid, _ = tunnel_ctx
    (root / ".env").write_text("API=secret", encoding="utf-8")
    (root / "app.sqlite3").write_text("sqlite-sim", encoding="utf-8")
    browser_dir = root / "User Data"
    browser_dir.mkdir()
    (browser_dir / "Cookies").write_text("cookie-data", encoding="utf-8")

    peer = Peer(
        admin,
        edge_http,
        None,
        label="fullpc",
        write_mode="allow_forever",
        tier_user_files="read",
    )
    listed = peer.call("list_workspaces")["workspaces"]
    drives = dict(fixed_drives())
    assert any(w["full_pc"] and w["id"] in drives for w in listed)
    drive_wid = next(w["id"] for w in listed if Path(root).anchor.upper() == w["name"])
    rel_main = str((root / "main.py").relative_to(Path(root).anchor)).replace("\\", "/")
    rel_env = str((root / ".env").relative_to(Path(root).anchor)).replace("\\", "/")
    rel_db = str((root / "app.sqlite3").relative_to(Path(root).anchor)).replace("\\", "/")
    rel_cookie = str((browser_dir / "Cookies").relative_to(Path(root).anchor)).replace("\\", "/")

    assert peer.call("read_file", workspace_id=drive_wid, path=rel_main) == {
        "content": "one\ntwo\n"
    }
    assert peer.call("write_file", workspace_id=drive_wid, path=rel_main, content="no") is None
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_env) is None
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_db) is None
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_cookie) is None

    admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={
            "workspace_ids": [],
            "write_mode": "allow_forever",
            "tier_user_files": "read_write",
            "tier_system": "read",
            "tier_ssh_secrets": "read",
            "tier_browser_data": "read",
            "tier_databases": "read_write",
        },
    ).raise_for_status()

    assert peer.call("read_file", workspace_id=drive_wid, path=rel_env) == {"content": "API=secret"}
    assert peer.call("write_file", workspace_id=drive_wid, path=rel_env, content="x") is None
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_cookie) == {
        "content": "cookie-data"
    }
    assert peer.call("write_file", workspace_id=drive_wid, path=rel_cookie, content="x") is None
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_db) == {"content": "sqlite-sim"}
    assert peer.call("write_file", workspace_id=drive_wid, path=rel_db, content="updated") == {
        "status": "updated"
    }

    if settings.data_dir.anchor.upper() == Path(root).anchor.upper():
        rel_bridge = str(settings.token_file.relative_to(Path(settings.data_dir).anchor)).replace(
            "\\", "/"
        )
        assert peer.call("read_file", workspace_id=drive_wid, path=rel_bridge) is None
        assert peer.call("write_file", workspace_id=drive_wid, path=rel_bridge, content="x") is None

    # Standalone sensitive tiers work under user dirs when tier_user_files='none',
    # while unrelated user files and Local AI Bridge data_dir stay strictly blocked.
    ssh_dir = root / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "config").write_text("Host demo", encoding="utf-8")
    rel_ssh = str(ssh_dir.relative_to(Path(root).anchor)).replace("\\", "/")
    rel_ssh_cfg = f"{rel_ssh}/config"
    admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={
            "workspace_ids": [],
            "write_mode": "allow_forever",
            "tier_user_files": "none",
            "tier_system": "none",
            "tier_ssh_secrets": "read",
            "tier_browser_data": "read",
            "tier_databases": "read_write",
        },
    ).raise_for_status()
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_main) is None
    assert peer.call("write_file", workspace_id=drive_wid, path=rel_main, content="no") is None
    rel_root = str(root.relative_to(Path(root).anchor)).replace("\\", "/")
    empty_dir = root / "empty_non_tier"
    empty_dir.mkdir()
    rel_empty = str(empty_dir.relative_to(Path(root).anchor)).replace("\\", "/")
    root_listing = peer.call("list_directory", workspace_id=drive_wid, path=rel_root)["entries"]
    listed_names = {entry["name"] for entry in root_listing}
    assert ".ssh" in listed_names
    assert "User Data" in listed_names
    assert "app.sqlite3" in listed_names
    assert "main.py" not in listed_names
    assert "empty_non_tier" not in listed_names
    assert peer.call("list_directory", workspace_id=drive_wid, path=rel_empty) is None
    assert peer.call("list_directory", workspace_id=drive_wid, path=rel_ssh)["entries"] == [
        {"name": "config", "directory": False}
    ]
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_ssh_cfg) == {
        "content": "Host demo"
    }
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_cookie) == {
        "content": "cookie-data"
    }
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_db) == {"content": "updated"}
    assert peer.call("write_file", workspace_id=drive_wid, path=rel_db, content="standalone") == {
        "status": "updated"
    }
    if settings.data_dir.anchor.upper() == Path(root).anchor.upper():
        rel_bridge = str(settings.token_file.relative_to(Path(settings.data_dir).anchor)).replace(
            "\\", "/"
        )
        assert peer.call("read_file", workspace_id=drive_wid, path=rel_bridge) is None
        assert peer.call("write_file", workspace_id=drive_wid, path=rel_bridge, content="x") is None


def test_cli_tiers_rules_arbitrary_powershell_and_uac_helper(tunnel_ctx, settings, root):
    admin, edge_http, wid, _ = tunnel_ctx
    bad_rule = {
        "rules": [{"effect": "allow", "target": "normal", "match_type": "regex", "pattern": "["}]
    }
    peer = Peer(
        admin,
        edge_http,
        wid,
        label="cli",
        command_mode="ask",
        normal_cli_tier="read_only",
        admin_cli_tier="scoped",
        admin_mode="allow_forever",
    )
    assert admin.put(f"{MCP_CLIENTS}/{peer.id}/cli-rules", json=bad_rule).status_code == 422
    for bad_regex in (
        "(a+)+$",
        "(a|aa)+$",
        "(a|a?)+$",
        r"(\w|\w\w)+$",
        "((a+))+",
        "((?:a|b))+",
        "([a-z]+){2,}",
        "(?#[)(a+)+$",
        "(?x)#[\n(a+)+$",
        "(?x)(a+) +$",
        "(?x:(a+) +)$",
        "(?ix)#[\n(a+)+$",
        "^(a+){,24}$",
        "^(a+){,}$",
        "^(a|aa){,24}$",
        "^(a{,2})+$",
        "(a+){,25}$",
        "(?i)(?:a+){,10}",
    ):
        redos_rule = {
            "rules": [
                {"effect": "allow", "target": "normal", "match_type": "regex", "pattern": bad_regex}
            ]
        }
        assert (
            admin.put(f"{MCP_CLIENTS}/{peer.id}/cli-rules", json=redos_rule).status_code == 422
        ), bad_regex
    for good_regex in (
        r"^Write-(Output|Error)\b",
        r"^git\s+(status|log|diff)\b",
        r"\.(ps1|cmd)$",
        r"(a\+)+",
        r"^git\s+status(\s+[a-z0-9_-]+)?$",
        r"^foo{,1}$",
        r"^(foo){,1}$",
    ):
        ok_rule = {
            "rules": [
                {
                    "effect": "allow",
                    "target": "normal",
                    "match_type": "regex",
                    "pattern": good_regex,
                }
            ]
        }
        assert admin.put(f"{MCP_CLIENTS}/{peer.id}/cli-rules", json=ok_rule).status_code == 200, (
            good_regex
        )

    assert peer.call("run_powershell", command="Write-Output ok; Remove-Item x") is None
    assert peer.call("run_powershell", command="Write-Output (Get-Date)") is None
    assert peer.call("run_powershell", command="echo {1}") is None
    assert peer.call("run_powershell", command="git diff --ext-diff") is None
    assert peer.call("run_powershell", command="git log --output=out.txt") is None
    assert peer.call("run_powershell", command="git push origin main") is None
    assert peer.call("run_powershell", command="git branch new-feature") is None
    assert peer.call("run_powershell", command="git tag v1.0.0") is None
    assert peer.call("run_powershell", command="git remote add origin https://example.com") is None
    for bypassed in (
        'git log -n 1 --"output"=x',
        "git log -n 1 --out'put'=x",
        'git diff --"out"put=x',
        'git show --"ext-diff" HEAD',
        'g"it" log -n 1 --"output"=x',
        'Write-Output -"command" x',
        'echo -en"c" abc',
        "git log -n 1 --\u201coutput\u201d=x",
        "git log -n 1 --\u2018output\u2019=x",
        "git log -n 1 --\u201eoutput\u201c=x",
        "git log -n 1 --\u201aoutput\u201b=x",
        "g\u201cit\u201d log -n 1 --\u201coutput\u201d=x",
        'git log -n 1 "--""output=C:\\evil.txt"',
        'git diff "--""ext-diff"',
        'git log -n 1 "--""config-env=FOO=BAR"',
        'git log -n 1 "--""git-dir=.git"',
        'git log -n 1 "--""output" C:\\evil.txt',
        'Write-Output "-""enc" abc',
        'Write-Output "-""command" x',
        "git log -n 1 \u201c--\u201d\u201coutput=C:\\evil.txt\u201d",
        "git diff \u201c--\u201d\u201cext-diff\u201d",
        "Write-Output \u201c-\u201d\u201cenc\u201d abc",
        "git log -n 1 \u2018--\u2019\u2018output\u2019 C:\\evil.txt",
        "git log -n 1 --o`utput=x",
        "Write-Output -e`nc abc",
        "git show --ext`-diff HEAD",
    ):
        assert peer.call("run_powershell", command=bypassed) is None
    assert peer.call("run_powershell", command="where.exe cmd") is not None
    ro_cmd_req = peer.call("run_command", command="count_lines", path="main.py")
    peer.decide(ro_cmd_req, decision="once")
    assert peer.call("run_command", command="count_lines", path="main.py") == {"lines": 2}
    ro_req = peer.call("run_powershell", command="Write-Output 'READ_ONLY_OK'")
    peer.decide(ro_req, decision="session")
    res = peer.call("run_powershell", command="Write-Output 'READ_ONLY_OK'")
    assert res["exit_code"] == 0 and res["stdout"].strip() == "READ_ONLY_OK"
    assert peer.call("run_powershell", command="git branch -a")["exit_code"] in (0, 128)

    multi_line = "Write-Output 'LINE1'\nWrite-Error 'ERR1'\ncmd /c 'exit 7'"

    admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={
            "workspace_ids": [wid],
            "command_mode": "allow_forever",
            "normal_cli_tier": "scoped",
            "admin_cli_tier": "full",
            "admin_mode": "allow_forever",
            "cli_rules": [
                {
                    "effect": "deny",
                    "target": "both",
                    "match_type": "starts_with",
                    "pattern": "git push",
                },
                {
                    "effect": "allow",
                    "target": "normal",
                    "match_type": "exact",
                    "pattern": "git status",
                },
                {
                    "effect": "allow",
                    "target": "normal",
                    "match_type": "ends_with",
                    "pattern": ".ps1",
                },
                {
                    "effect": "allow",
                    "target": "normal",
                    "match_type": "regex",
                    "pattern": r"^Write-(Output|Error)\b",
                },
                {
                    "effect": "allow",
                    "target": "normal",
                    "match_type": "exact",
                    "pattern": multi_line,
                },
            ],
        },
    ).raise_for_status()
    assert peer.call("run_powershell", command="git push") is None
    assert peer.call("run_powershell", command="Remove-Item foo") is None
    # The regex rule covers one statement. These three run because an exact rule lists them.
    assert peer.call("run_powershell", command="Write-Output 'A'\nWrite-Output 'B'") is None
    multi = peer.call("run_powershell", command=multi_line)
    assert multi["exit_code"] == 7
    assert "LINE1" in multi["stdout"]
    assert "ERR1" in multi["stderr"]

    with running_helper(settings.data_dir):
        elevated = peer.call(
            "run_admin_command", command="Write-Output 'ADMIN_OK'; Write-Error 'ADMIN_ERR'"
        )
        assert elevated["exit_code"] == 0
        assert "ADMIN_OK" in elevated["stdout"]
        assert "ADMIN_ERR" in elevated["stderr"]
        assert not (settings.data_dir / admin_helper.HANDOFF_FILE).exists()
        large = peer.call(
            "run_admin_command", command="Write-Output ('\\' * 32000); Write-Error ('\\' * 32000)"
        )
        assert large["exit_code"] == 0 and len(large["stdout"].strip()) == 32000
        assert len(large["stderr"]) > 30000
        raw_alias = peer.call("run_admin_command", command="flush_dns")
        assert "flush_dns" in raw_alias["stderr"] and "not recognized" in raw_alias["stderr"]

    uac = admin.get("/api/v1/system/uac").json()
    assert uac["mode"] == "portable" and uac["task_eligible"] is False
    assert admin.post("/api/v1/system/uac/task").status_code == 409
    assert admin.put("/api/v1/system/uac", json={"mode": "task"}).status_code == 409


def test_scheduled_task_xml_must_match_this_build_folder_and_user(tmp_path):
    exe = (tmp_path / "lab-service.exe").resolve()
    other_exe = (tmp_path / "other.exe").resolve()
    user_sid = admin_helper._current_user_sid_str()

    def matches(xml, *, encoding="utf-16", data_dir=tmp_path):
        return admin_helper.task_matches(xml.encode(encoding), exe, data_dir)

    registered = admin_helper._build_task_xml(exe, tmp_path, user_sid)
    assert matches(registered)
    # schtasks.exe /Query /XML emits single-byte text that still declares encoding="UTF-16".
    assert matches(registered, encoding="utf-8")
    # Another data folder, executable or Windows user must not be accepted.
    assert not matches(registered, data_dir=tmp_path / "other-data")
    assert not matches(admin_helper._build_task_xml(other_exe, tmp_path, user_sid))
    other_sid = "S-1-5-21-123456789-987654321-111222333-9999"
    assert not matches(admin_helper._build_task_xml(exe, tmp_path, other_sid))
    unicode_dir = tmp_path / "Üser-LAB"
    assert matches(admin_helper._build_task_xml(exe, unicode_dir, user_sid), data_dir=unicode_dir)

    # Extra arguments, unquoted whitespace, relative paths and flag collisions fail.
    arguments = f'--admin-helper-task "{tmp_path}"'
    assert arguments in registered
    for altered in (
        f"{arguments} --extra",
        f"--admin-helper-task {tmp_path} --extra",
        '--admin-helper-task "relative\\data"',
        f'--admin-helper-task-other "{tmp_path}"',
        f'--admin-helper "{tmp_path}"',
    ):
        assert not matches(registered.replace(arguments, altered)), altered
    spaced = tmp_path / "dir with space"
    quoted = admin_helper._build_task_xml(exe, spaced, user_sid)
    assert matches(quoted, data_dir=spaced)
    assert not matches(quoted.replace(f'"{spaced}"', str(spaced)), data_dir=spaced)
    assert admin_helper._parse_task_data_dir("--admin-helper-task relative") is None
    assert not admin_helper.task_matches(b"", exe, tmp_path)
    assert not admin_helper.task_matches(b"<not-xml", exe, tmp_path)

    # The real schtasks.exe has no task that belongs to this source checkout.
    assert admin_helper.query_scheduled_task(tmp_path)["task_registered"] is False


def test_scheduled_task_xml_decoding():
    decode = admin_helper._decode_task_xml
    cp1252 = '<?xml version="1.0" encoding="cp1252"?><T>café</T>'
    assert decode(cp1252.encode("cp1252")) == cp1252
    assert decode("<T>ok</T>".encode("utf-8-sig")) == "<T>ok</T>"
    false_header = '<?xml version="1.0" encoding="UTF-16"?><T>café</T>'
    assert decode(false_header.encode("utf-8")) == false_header
    assert "café" in decode(false_header.encode("cp1252"))
    plain = '<?xml version="1.0"?><T>ok</T>'
    assert decode(plain.encode("utf-16-le")) == plain
    assert decode(plain.encode("utf-16-be")) == plain


def test_task_installation_refuses_unsafe_callers_and_sids(tmp_path):
    # Source checkouts are never eligible, so nothing here can raise a UAC prompt.
    with pytest.raises(PermissionError, match="not a source venv"):
        admin_helper.install_scheduled_task(tmp_path)
    assert list(tmp_path.iterdir()) == []
    assert admin_helper._install_task_elevated(tmp_path) == 1
    assert admin_helper.main([admin_helper.INSTALL_TASK_FLAG]) == 2
    assert admin_helper.main([admin_helper.INSTALL_TASK_FLAG, str(tmp_path), "a", "b"]) == 2

    for bad_sid in (
        "",
        "not-a-sid",
        "S-1-5-21-bad",
        "S-1-5-21-1-2",
        "S-1-12-1-1-2",
        "<UserId>evil</UserId>",
        "S-1-1-0",
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-32-544",
        "S-1-5-80-123-456",
        "S-1-5-21-99999999999999999-1-1-1",
        "S-1-12-1-99999999999999999-1-1-1",
        "S-1-5-21-01-1-1-1",
    ):
        with pytest.raises((ValueError, pywintypes.error)):
            admin_helper._validate_user_sid(bad_sid)
    for good_sid in (
        "S-1-5-21-123456789-987654321-111222333-1001",
        "S-1-12-1-123456789-987654321-111222333-444555666",
    ):
        assert admin_helper._validate_user_sid(good_sid) == good_sid


def test_task_folder_acl_and_writable_path_detection(tmp_path):
    assert admin_helper.WRITE_MASK & win32con.GENERIC_ALL
    locked = tmp_path / "admin-only"
    win32file.CreateDirectory(str(locked), admin_helper._admin_security_attributes())
    descriptor = win32security.GetFileSecurity(str(locked), win32security.DACL_SECURITY_INFORMATION)
    assert descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
    dacl = descriptor.GetSecurityDescriptorDacl()
    granted = {
        win32security.ConvertSidToStringSid(dacl.GetAce(index)[2])
        for index in range(dacl.GetAceCount())
    }
    assert granted == {"S-1-5-32-544", "S-1-5-18"}  # Administrators and SYSTEM only.
    # The creating user still owns the folder, so it can restore access and remove it.
    win32security.SetNamedSecurityInfo(
        str(locked),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.UNPROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        win32security.ACL(),
        None,
    )
    locked.rmdir()

    # Folders the current user owns or can write never qualify for a Highest-privilege task.
    if admin_helper.shell.IsUserAnAdmin():
        pytest.skip("Ownership checks apply to a normal, unelevated user")
    assert admin_helper._non_admin_writable(tmp_path, tmp_path) is True
    assert admin_helper._non_admin_writable(admin_helper.SYSTEM, admin_helper.SYSTEM) is False


def test_helper_startup_failures_propagate_and_clean_up_handoff(tmp_path):
    with pytest.raises(OSError):
        admin_helper.run_powershell_process(
            tmp_path / "missing", "Write-Output ok", allow_admin=True
        )
    bridge = desktop.AdminBridge()
    with pytest.raises(PermissionError, match="not a source venv"):
        bridge.ensure_started(tmp_path, "task")
    assert not (tmp_path / admin_helper.HANDOFF_FILE).exists()
    assert bridge.is_alive() is False

    # The helper entry point refuses to serve without administrator rights.
    if not admin_helper.shell.IsUserAnAdmin():
        admin_helper.write_handoff(tmp_path)
        assert admin_helper.serve_pipe(tmp_path) == 1
        assert (tmp_path / admin_helper.HANDOFF_FILE).exists()


def test_admin_pipe_rejects_other_processes_and_untrusted_task_parent(tmp_path):
    # Scheduled Task mode rejects a parent whose image path is not the trusted executable.
    admin_helper.write_handoff(tmp_path)
    assert admin_helper.serve_handoff(tmp_path, tmp_path / "lab-service.exe") == 1
    assert not (tmp_path / admin_helper.HANDOFF_FILE).exists()

    # A different process gets no reply, even when it knows the pipe name and token.
    intruder = (
        "import json, sys\n"
        "try:\n"
        "    with open(sys.argv[1], 'r+b', buffering=0) as pipe:\n"
        "        request = {'token': sys.argv[2], 'action': 'ping'}\n"
        "        pipe.write(json.dumps(request).encode() + b'\\n')\n"
        "        reply = pipe.read(4096)\n"
        "except OSError:\n"
        "    reply = b''\n"
        "print('answered' if reply else 'rejected')\n"
    )
    with running_helper(tmp_path) as bridge:
        attempt = subprocess.run(
            [sys.executable, "-c", intruder, bridge.pipe_name, bridge.token],
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        assert attempt.stdout.strip() == "rejected"
        wait_for_pipe(bridge.pipe_name)
        assert bridge._call_pipe({"action": "ping"}) == {"ok": True, "admin": True}


def test_permissions_put_rejects_rule_id_and_accepts_ui_shape(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(
        admin,
        edge_http,
        wid,
        label="ui-shape",
        command_mode="ask",
        normal_cli_tier="read_only",
    )
    row = next(c for c in admin.get(MCP_CLIENTS).json() if c["id"] == peer.id)
    assert row["normal_cli_tier"] == "read_only"
    assert row["cli_rules"] and "id" in row["cli_rules"][0]

    # Sending raw cli_rules with id must fail 422 (extra_forbidden).
    bad_payload = {
        "workspace_ids": row["workspace_ids"],
        "write_mode": row["write_mode"],
        "command_mode": row["command_mode"],
        "admin_mode": row["admin_mode"],
        "browser_mode": row["browser_mode"],
        "tier_workspaces": row["tier_workspaces"],
        "tier_user_files": row["tier_user_files"],
        "tier_system": row["tier_system"],
        "tier_ssh_secrets": row["tier_ssh_secrets"],
        "tier_browser_data": row["tier_browser_data"],
        "tier_databases": row["tier_databases"],
        "normal_cli_tier": row["normal_cli_tier"],
        "admin_cli_tier": row["admin_cli_tier"],
        "cli_rules": row["cli_rules"],
    }
    assert admin.put(f"{MCP_CLIENTS}/{peer.id}/permissions", json=bad_payload).status_code == 422

    # Stripping id (matching Permissions.tsx initialDraft) must succeed 200.
    good_payload = {
        **bad_payload,
        "cli_rules": [
            {k: r[k] for k in ("effect", "target", "match_type", "pattern")}
            for r in row["cli_rules"]
        ],
    }
    assert admin.put(f"{MCP_CLIENTS}/{peer.id}/permissions", json=good_payload).status_code == 200


def test_explicit_deny_mode_preserved_in_grants_and_api(tunnel_ctx, settings):
    from local_ai_bridge.mcp_server.management import Grants

    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(
        admin,
        edge_http,
        wid,
        label="explicit-deny",
        command_mode="ask",
        normal_cli_tier="full",
        admin_mode="ask",
        admin_cli_tier="full",
    )

    def api_client() -> dict:
        return next(c for c in admin.get(MCP_CLIENTS).json() if c["id"] == peer.id)

    def db_row():
        with connect(settings.database) as db:
            return db.execute(
                "SELECT command_mode, admin_mode, normal_cli_tier, admin_cli_tier "
                "FROM mcp_clients WHERE id=?",
                (peer.id,),
            ).fetchone()

    # Omitted mode defaults to "ask" when a non-"none" tier is supplied.
    omitted = Grants(
        workspace_ids=[wid], normal_cli_tier="read_only", admin_cli_tier="full"
    ).resolved()
    assert omitted["command_mode"] == "ask" and omitted["normal_cli_tier"] == "read_only"
    assert omitted["admin_mode"] == "ask" and omitted["admin_cli_tier"] == "full"

    # Explicit "deny" must never be silently rewritten to "ask".
    for payload in (
        {"workspace_ids": [wid], "command_mode": "deny", "normal_cli_tier": "full"},
        {"workspace_ids": [wid], "command_mode": "deny", "normal_cli_tier": "read_only"},
        {"workspace_ids": [wid], "command_mode": "deny", "normal_cli_tier": "scoped"},
    ):
        res = admin.put(f"{MCP_CLIENTS}/{peer.id}/permissions", json=payload)
        assert res.status_code == 200, payload
        row = db_row()
        api = api_client()
        assert row["command_mode"] == "deny" and row["normal_cli_tier"] == "none", payload
        assert api["command_mode"] == "deny" and api["normal_cli_tier"] == "none", payload

    for payload in (
        {"workspace_ids": [wid], "admin_mode": "deny", "admin_cli_tier": "full"},
        {"workspace_ids": [wid], "admin_mode": "deny", "admin_cli_tier": "scoped"},
    ):
        res = admin.put(f"{MCP_CLIENTS}/{peer.id}/permissions", json=payload)
        assert res.status_code == 200, payload
        row = db_row()
        api = api_client()
        assert row["admin_mode"] == "deny" and row["admin_cli_tier"] == "none", payload
        assert api["admin_mode"] == "deny" and api["admin_cli_tier"] == "none", payload

    # Tier "none" continues to force mode "deny".
    forced = Grants(
        workspace_ids=[wid],
        command_mode="allow_forever",
        normal_cli_tier="none",
        admin_mode="allow_forever",
        admin_cli_tier="none",
    ).resolved()
    assert forced["command_mode"] == "deny" and forced["normal_cli_tier"] == "none"
    assert forced["admin_mode"] == "deny" and forced["admin_cli_tier"] == "none"

    # Omitted mode with non-"none" tier via PUT enables "ask" as expected.
    admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={"workspace_ids": [wid], "normal_cli_tier": "full", "admin_cli_tier": "full"},
    ).raise_for_status()
    api = api_client()
    assert api["command_mode"] == "ask" and api["normal_cli_tier"] == "full"
    assert api["admin_mode"] == "ask" and api["admin_cli_tier"] == "full"


def test_bump_epoch_preserves_remote_sessions(settings):
    from local_ai_bridge.mcp_server.approvals import Action
    from local_ai_bridge.mcp_server.server import MCPService

    svc = MCPService(settings.database)
    gw_epoch = svc.sharing_epochs["web_mcp"]
    remote_epoch = svc.sharing_epochs["remote"]
    svc.session_owners["sid-gw"] = ("cid-gw", "web_mcp")
    svc.session_owners["sid-rm"] = ("cid-rm", "remote")
    svc.approvals.grant_session("cid-gw", "mcp:sid-gw", "write")
    svc.approvals.grant_session("cid-gw", f"client:cid-gw:web_mcp:{gw_epoch}", "command")
    svc.approvals.grant_session("cid-rm", "mcp:sid-rm", "write")
    svc.approvals.grant_session("cid-rm", f"client:cid-rm:remote:{remote_epoch}", "command")
    gw_stateful = svc.approvals.require(
        Action("cid-gw", "w1", "write_file", "a.txt", "1", None),
        "v1",
        category="write",
        session_key="mcp:sid-gw",
    )["approval_id"]
    gw_stateless = svc.approvals.require(
        Action("cid-gw", "w1", "write_file", "b.txt", "2", None),
        "v1",
        category="write",
        session_key=f"client:cid-gw:web_mcp:{gw_epoch}",
    )["approval_id"]
    rm_stateful = svc.approvals.require(
        Action("cid-rm", "w1", "write_file", "c.txt", "3", None),
        "v1",
        category="write",
        session_key="mcp:sid-rm",
    )["approval_id"]
    rm_stateless = svc.approvals.require(
        Action("cid-rm", "w1", "write_file", "d.txt", "4", None),
        "v1",
        category="write",
        session_key=f"client:cid-rm:remote:{remote_epoch}",
    )["approval_id"]

    svc.bump_epoch("web_mcp")

    assert "sid-gw" not in svc.session_owners
    assert svc.session_owners.get("sid-rm") == ("cid-rm", "remote")
    assert not svc.approvals.has_session_grant("cid-gw", "mcp:sid-gw", "write")
    assert not svc.approvals.has_session_grant(
        "cid-gw", f"client:cid-gw:web_mcp:{gw_epoch}", "command"
    )
    assert svc.approvals.has_session_grant("cid-rm", "mcp:sid-rm", "write")
    assert svc.approvals.has_session_grant(
        "cid-rm", f"client:cid-rm:remote:{remote_epoch}", "command"
    )
    assert gw_stateful not in svc.approvals.tickets
    assert gw_stateless not in svc.approvals.tickets
    assert rm_stateful in svc.approvals.tickets
    assert rm_stateless in svc.approvals.tickets


def test_status_nonblocking_while_admin_bridge_lock_held(admin):
    bridge = desktop._BRIDGE
    with bridge._state_lock:
        old_running = bridge._running
        bridge._running = True
    try:
        assert bridge.lock.acquire(timeout=2)
        try:
            start = time.monotonic()
            res = admin.get("/api/v1/status")
            elapsed = time.monotonic() - start
            assert res.status_code == 200
            assert elapsed < 2.0
            assert res.json()["uac"]["helper_running"] is True
        finally:
            bridge.lock.release()
    finally:
        with bridge._state_lock:
            bridge._running = old_running

    # A real schtasks.exe query that cannot finish in time must not raise or report a task.
    assert admin_helper.query_scheduled_task(timeout=0.001)["task_registered"] is False


def test_cli_embedded_quote_redos_uac_errors_and_standalone_traversal(tunnel_ctx, tmp_path):
    from local_ai_bridge.mcp_server import cli_policy, management, permissions

    admin, edge_http, wid, _ = tunnel_ctx

    # Embedded-quote bypasses must fail in read_only mode.
    for cmd in (
        'git log -n 1 --"output"=x',
        "git log -n 1 --out'put'=x",
        'git diff --"out"put=x',
        'git show --"ext-diff" HEAD',
        'g"it" log -n 1 --"output"=x',
        'Write-Output -"command" x',
        'echo -en"c" abc',
        "git show --text'conv' HEAD",
        "git log -n 1 --\u201coutput\u201d=x",
        "git log -n 1 --\u2018output\u2019=x",
        "git log -n 1 --\u201eoutput\u201c=x",
        "git log -n 1 --\u201aoutput\u201b=x",
        "git log -n 1 --\u201cout\u201dput=x",
        "Write-Output -\u201ccommand\u201d x",
        "git show --\u201cext-diff\u201d HEAD",
        'git log -n 1 "--""output=C:\\evil.txt"',
        'git diff "--""ext-diff"',
        'git log -n 1 "--""config-env=FOO=BAR"',
        'git log -n 1 "--""git-dir=.git"',
        'git log -n 1 "--""output" C:\\evil.txt',
        'Write-Output "-""enc" abc',
        'Write-Output "-""command" x',
        "git log -n 1 \u201c--\u201d\u201coutput=C:\\evil.txt\u201d",
        "git diff \u201c--\u201d\u201cext-diff\u201d",
        "Write-Output \u201c-\u201d\u201cenc\u201d abc",
        "git log -n 1 --o`utput=x",
        "Write-Output -e`nc abc",
        'git log -n 1 --"unclosed',
    ):
        assert cli_policy.is_read_only_command(cmd) is False, cmd
    assert cli_policy.is_read_only_command("Write-Output 'READ_ONLY_OK'") is True
    assert cli_policy.is_read_only_command("Write-Output \u2018READ_ONLY_OK\u2019") is True
    assert cli_policy.is_read_only_command("git log -n 1") is True
    assert cli_policy.is_read_only_command('Write-Output "hello world"') is True
    assert cli_policy._tokenize_powershell('git log "--""output=C:\\evil.txt"') == [
        "git",
        "log",
        '--"output=C:\\evil.txt',
    ]
    assert cli_policy._tokenize_powershell('git log "a" "b"') == ["git", "log", "a", "b"]
    assert cli_policy._tokenize_powershell('git branch ""') == ["git", "branch", ""]
    # Direct _normalize_token check across U+2018-U+201E.
    assert cli_policy._normalize_token("--\u201coutput\u201d=x") == "--output=x"
    assert cli_policy._normalize_token("--\u2018\u2019\u201a\u201b\u201c\u201d\u201eout") == "--out"

    # Default CLI rules must stay valid under tightened ReDoS validation.
    for rule in cli_policy.DEFAULT_CLI_RULES:
        cli_policy.validate_regex(rule["pattern"])

    # Declined and denied UAC prompts map to clean 409/503 responses instead of 500.
    cancelled = pywintypes.error(1223, "ShellExecuteEx", "The operation was canceled by the user.")
    denied = pywintypes.error(5, "ShellExecuteEx", "Access is denied.")
    declined = management._uac_http_error(cancelled, 503)
    assert declined.status_code == 409 and "cancel" in declined.detail.lower()
    assert management._uac_http_error(denied, 503).status_code == 503

    # Standalone sensitive tier traversal: expose only ancestor dirs leading to enabled tiers.
    drive = tmp_path / "drive"
    alice = drive / "Users" / "Alice"
    (alice / ".ssh").mkdir(parents=True)
    (alice / ".ssh" / "config").write_text("Host demo", encoding="utf-8")
    (alice / "notes.txt").write_text("secret note", encoding="utf-8")
    (alice / "empty_dir").mkdir()
    (drive / "Windows").mkdir()
    (drive / "Windows" / "system.ini").write_text("win", encoding="utf-8")
    tiers = permissions.AccessTiers(full_pc=True, user_files="none", ssh_secrets="read")

    root_entries, _ = permissions.scan(
        drive, set(), recursive=False, tiers=tiers, allow_traverse=True
    )
    assert root_entries == [("Users", True)]
    users_entries, _ = permissions.scan(
        drive / "Users",
        set(),
        recursive=False,
        tiers=tiers,
        prefix_parts=["Users"],
        allow_traverse=True,
    )
    assert users_entries == [("Alice", True)]
    alice_entries, _ = permissions.scan(
        alice,
        set(),
        recursive=False,
        tiers=tiers,
        prefix_parts=["Users", "Alice"],
        allow_traverse=True,
    )
    assert alice_entries == [(".ssh", True)]
    empty_entries, _ = permissions.scan(
        alice / "empty_dir",
        set(),
        recursive=False,
        tiers=tiers,
        prefix_parts=["Users", "Alice", "empty_dir"],
        allow_traverse=True,
    )
    assert empty_entries == []
    with pytest.raises(PermissionError):
        permissions.relative_parts("Users/Alice/notes.txt", set(), tiers, allow_traverse=False)
    with pytest.raises(PermissionError):
        permissions.relative_parts("Windows", set(), tiers, allow_traverse=True)

    # Full PC approval payloads include workspace_label for the UI.
    from local_ai_bridge.mcp_server.approvals import Action

    drive_wid, drive_name = fixed_drives()[0]
    peer = Peer(
        admin,
        edge_http,
        None,
        label="fullpc-approval",
        write_mode="ask",
        tier_user_files="read_write",
    )
    approvals = admin.app.state.web_mcp.service.approvals
    ticket = approvals.require(
        Action(peer.id, drive_wid, "write_file", "demo.txt", "hi", None),
        "new",
        category="write",
    )
    items = admin.get(APPROVALS).json()
    item = next(i for i in items if i["id"] == ticket["approval_id"])
    assert item["workspace_label"] == f"Full PC ({drive_name})"
    admin.post(f"{APPROVALS}/{ticket['approval_id']}", json={"decision": "deny"})


def test_isolated_browser(tunnel_ctx):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    admin, edge_http, wid, _ = tunnel_ctx

    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"""<title>LAB</title><input id="name">
                <button onclick="document.body.innerText=document.querySelector('input').value">
                Try</button>"""
            )

    user = Peer(admin, edge_http, wid, label="browser", browser_mode="ask")
    for url in ("file:///C:/demo", "http://example.org", "https://name:secret@example.org"):
        assert user.call("browser_task", url=url) is None
    with ThreadingHTTPServer(("127.0.0.1", 0), Page) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            args = {
                "url": f"http://127.0.0.1:{srv.server_port}/",
                "steps": [
                    {"action": "fill", "selector": "#name", "text": "Local AI Bridge TEST"},
                    {"action": "click", "selector": "button"},
                ],
            }
            user.decide(user.call("browser_task", **args))
            page = user.call("browser_task", **args)
            assert page and page["text"] == "Local AI Bridge TEST" and page["title"] == "LAB"
        finally:
            srv.shutdown()


def test_standalone_tier_full_pc_command_and_browser_cwd(tunnel_ctx, settings, root):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    admin, edge_http, _, _ = tunnel_ctx
    drive_wid = next(wid for wid, drive in fixed_drives() if drive == Path(root).anchor.upper())
    rel_root = str(Path(root).relative_to(Path(root).anchor)).replace("\\", "/")
    rel_main = f"{rel_root}/main.py"
    peer = Peer(
        admin,
        edge_http,
        None,
        label="standalone-cmd-browser",
        command_mode="allow_forever",
        admin_mode="allow_forever",
        browser_mode="allow_forever",
        normal_cli_tier="full",
        admin_cli_tier="full",
        tier_user_files="none",
        tier_system="none",
        tier_ssh_secrets="read_write",
        tier_browser_data="none",
        tier_databases="none",
    )

    class OkPage(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<title>LAB-Standalone</title><main>standalone ok</main>")

        def log_message(self, format, *args):
            return

    ver_result = peer.call("run_command", workspace_id=drive_wid, command="ver")
    assert ver_result and "version" in ver_result

    with ThreadingHTTPServer(("127.0.0.1", 0), OkPage) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/"
            browse_result = peer.call("browser_task", workspace_id=drive_wid, url=url)
            assert browse_result == {
                "title": "LAB-Standalone",
                "text": "standalone ok",
                "truncated": False,
            }
        finally:
            srv.shutdown()

    ps_result = peer.call(
        "run_powershell", workspace_id=drive_wid, path=".", command="(Get-Location).Path"
    )
    assert ps_result and ps_result["exit_code"] == 0
    assert ps_result["stdout"].strip().upper() == Path(root).anchor.upper()

    with running_helper(settings.data_dir):
        admin_result = peer.call(
            "run_admin_command",
            workspace_id=drive_wid,
            path=".",
            command="(Get-Location).Path",
        )
        assert admin_result and admin_result["exit_code"] == 0
        assert admin_result["stdout"].strip().upper() == Path(root).anchor.upper()

    # Non-tier files and subdirectories under C:\Users\... stay strictly denied.
    assert peer.call("read_file", workspace_id=drive_wid, path=rel_main) is None
    assert (
        peer.call("run_command", workspace_id=drive_wid, command="count_lines", path=rel_main)
        is None
    )
    assert (
        peer.call("run_powershell", workspace_id=drive_wid, path=rel_root, command="Get-Location")
        is None
    )

    # If no Full PC tier grants access, drive-root command/browser calls remain denied.
    admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={
            "workspace_ids": [],
            "command_mode": "allow_forever",
            "admin_mode": "allow_forever",
            "browser_mode": "allow_forever",
            "normal_cli_tier": "full",
            "admin_cli_tier": "full",
            "tier_user_files": "none",
            "tier_system": "none",
            "tier_ssh_secrets": "none",
            "tier_browser_data": "none",
            "tier_databases": "none",
        },
    ).raise_for_status()
    assert peer.call("run_command", workspace_id=drive_wid, command="ver") is None
    assert peer.call("browser_task", workspace_id=drive_wid, url="http://127.0.0.1:1234/") is None


def test_session_grant_not_persisted_on_audit_sqlite_error(tunnel_ctx, settings):
    from local_ai_bridge.mcp_server.approvals import Action

    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(admin, edge_http, wid, label="session-rollback", write_mode="ask")
    approvals = admin.app.state.web_mcp.service.approvals
    approvals.session_grants.clear()

    pending = approvals.require(
        Action(peer.id, wid, "write_file", "demo.txt", "hello", None),
        "new",
        category="write",
        session_key="mcp:sid-rollback",
        session_scoped=True,
    )
    ticket_id = pending["approval_id"]

    # A trigger makes SQLite itself refuse the audit row.
    with connect(settings.database) as db:
        db.execute(
            "CREATE TRIGGER refuse_audit BEFORE INSERT ON audit_events "
            "BEGIN SELECT RAISE(ABORT, 'audit refused'); END"
        )
    resp = admin.post(f"{APPROVALS}/{ticket_id}", json={"decision": "session"})
    with connect(settings.database) as db:
        db.execute("DROP TRIGGER refuse_audit")
    assert resp.status_code == 503
    assert approvals.session_grants == set()
    assert approvals.tickets[ticket_id].status == "denied"


def test_request_feature_and_report_bug_lifecycle(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(admin, edge_http, wid, label="feedback-user")

    listed_tools = {t["name"] for t in peer.rpc("tools/list").json()["result"]["tools"]}
    assert {"request_feature", "report_bug"} <= listed_tools

    # Auto-allowed with zero approval prompts even when all restricted modes are denied.
    feature = peer.call(
        "request_feature",
        title="  Keyboard shortcut for triage  ",
        description="  Allow pressing R to resolve the selected item.  ",
        priority="high",
        category="desktop",
        details="Improves review speed in the Feedback tab.",
    )
    assert feature["status"] == "submitted"
    assert feature["kind"] == "feature"
    assert feature["priority"] == "high"
    assert feature["item_status"] == "open"

    bug = peer.call(
        "report_bug",
        title="  Tunnel status race  ",
        description="  Concurrent close raised AttributeError.  ",
        severity="critical",
        category="   ",
        details="   ",
    )
    assert bug["status"] == "submitted"
    assert bug["kind"] == "bug"
    assert bug["severity"] == "critical"
    assert bug["item_status"] == "open"

    assert admin.get(APPROVALS).json() == []

    # Invalid inputs fail cleanly without storing rows.
    assert peer.call("request_feature", title="   ", description="Valid") is None
    assert peer.call("report_bug", title="Valid", description="bad\0byte") is None
    assert peer.call("request_feature", title="x", description="y", severity="high") is None
    assert peer.call("report_bug", title="x", description="y", priority="high") is None
    assert peer.call("report_bug", title="x", description="y", extra="nope") is None

    # List & filter via management API.
    all_items = admin.get("/api/v1/feedback").json()
    assert len(all_items) == 2
    bugs = admin.get("/api/v1/feedback?kind=bug").json()
    assert len(bugs) == 1
    assert bugs[0]["id"] == bug["id"]
    assert bugs[0]["title"] == "Tunnel status race"
    assert bugs[0]["category"] is None
    assert bugs[0]["details"] is None
    assert bugs[0]["severity"] == "critical"
    assert bugs[0]["priority"] is None

    features = admin.get("/api/v1/feedback?kind=feature&status=open").json()
    assert len(features) == 1
    assert features[0]["id"] == feature["id"]
    assert features[0]["title"] == "Keyboard shortcut for triage"
    assert features[0]["priority"] == "high"
    assert features[0]["severity"] is None

    # Update status, verify filtering, and check error handling.
    updated = admin.patch(f"/api/v1/feedback/{bug['id']}", json={"status": "resolved"})
    assert updated.status_code == 200
    assert updated.json()["status"] == "resolved"
    assert [i["id"] for i in admin.get("/api/v1/feedback?status=resolved").json()] == [bug["id"]]
    assert admin.patch(f"/api/v1/feedback/{bug['id']}", json={"status": "bogus"}).status_code == 422
    assert (
        admin.patch(
            "/api/v1/feedback/00000000-0000-4000-8000-000000000000", json={"status": "open"}
        ).status_code
        == 404
    )

    # Delete item and verify 404 for unknown ID.
    assert admin.delete(f"/api/v1/feedback/{feature['id']}").status_code == 204
    assert admin.delete("/api/v1/feedback/00000000-0000-4000-8000-000000000000").status_code == 404
    assert [i["id"] for i in admin.get("/api/v1/feedback").json()] == [bug["id"]]

    # Verify audit events recorded for submissions, failures, status change, and deletion.
    audit_rows = admin.get("/api/v1/audit").json()
    ops = {(r["operation"], r["outcome"], r["target_id"]) for r in audit_rows}
    assert ("mcp.request_feature", "success", feature["id"]) in ops
    assert ("mcp.report_bug", "success", bug["id"]) in ops
    assert ("mcp.report_bug", "failed", None) in ops
    assert ("mcp.request_feature", "failed", None) in ops
    assert ("mcp.feedback.status", "resolved", bug["id"]) in ops
    assert ("mcp.feedback.delete", "success", feature["id"]) in ops

    # Non-revoked client with no remaining workspaces can still submit feedback.
    assert admin.delete(f"{WORKSPACES}/{wid}").status_code == 204
    still_ok = peer.call("report_bug", title="After workspace removal", description="Still works.")
    assert still_ok is not None and still_ok["status"] == "submitted"

    # Revoked client is denied even if called directly via MCPService._call.
    assert admin.delete(f"{MCP_CLIENTS}/{peer.id}").status_code == 204
    svc = admin.app.state.web_mcp.service
    refused = svc._call(
        peer.id,
        "report_bug",
        {"title": "Revoked attempt", "description": "Should fail"},
        "client:revoked",
        False,
    )
    assert getattr(refused, "isError", False) is True
    assert len(admin.get("/api/v1/feedback").json()) == 2


def test_large_management_payloads_and_grants_cli_rules_cap(tunnel_ctx):
    admin, edge_http, wid, _ = tunnel_ctx
    peer = Peer(admin, edge_http, wid, label="large-payloads")

    # 100 x 512-char CLI rules (~59 KB) exceed the old 16 KB body limit.
    rules = [
        {
            "effect": "allow",
            "target": "normal",
            "match_type": "exact",
            "pattern": f"r{i:03d}-" + ("x" * 507),
        }
        for i in range(100)
    ]
    res = admin.put(f"{MCP_CLIENTS}/{peer.id}/cli-rules", json={"rules": rules})
    assert res.status_code == 200 and res.json()["count"] == 100

    # Same 100 rules through PUT /permissions (Grants.cli_rules) succeed; 101 fails with 422.
    res = admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={"workspace_ids": [wid], "cli_rules": rules},
    )
    assert res.status_code == 200
    too_many = [*rules, {**rules[0], "pattern": "extra"}]
    res = admin.put(
        f"{MCP_CLIENTS}/{peer.id}/permissions",
        json={"workspace_ids": [wid], "cli_rules": too_many},
    )
    assert res.status_code == 422

    # 64 x 255-char exclusions (~17 KB) also exceed the old 16 KB body limit.
    exclusions = [f"e{i:02d}" + ("a" * 252) for i in range(64)]
    res = admin.patch(f"{WORKSPACES}/{wid}", json={"read_only": True, "exclusions": exclusions})
    assert res.status_code == 200
    assert len(res.json()["exclusions"]) == 64


def test_admin_pipe_survives_client_disconnects(tmp_path):
    with running_helper(tmp_path) as bridge:
        for _ in range(5):
            open_pipe(bridge.pipe_name).Close()
        wait_for_pipe(bridge.pipe_name)
        assert bridge._call_pipe({"action": "ping"}) == {"ok": True, "admin": True}


def test_admin_pipe_errors_that_are_not_disconnects_propagate(tmp_path):
    pipe_name, _ = admin_helper.write_handoff(tmp_path)
    server = win32pipe.CreateNamedPipe(
        pipe_name,
        win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_WAIT,
        1,
        4096,
        4096,
        0,
        None,
    )
    try:
        # A client that hangs up reads as an empty line.
        open_pipe(pipe_name).Close()
        assert admin_helper._read_pipe_line(server) == b""
        # Another process already holds the only instance of this name, so serving must fail.
        with pytest.raises(pywintypes.error) as busy:
            admin_helper.serve_handoff(tmp_path)
        assert busy.value.winerror not in admin_helper._TRANSIENT_PIPE_ERRORS
    finally:
        server.Close()

    write_only = win32file.CreateFile(
        str(tmp_path / "write-only.txt"),
        win32con.GENERIC_WRITE,
        0,
        None,
        win32con.CREATE_NEW,
        win32file.FILE_FLAG_OVERLAPPED,
        None,
    )
    try:
        with pytest.raises(pywintypes.error) as denied:
            admin_helper._read_pipe_line(write_only)
        assert denied.value.winerror == 5
    finally:
        write_only.Close()

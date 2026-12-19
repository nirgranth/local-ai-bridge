"""Run the connector behind a real HTTPS edge and the real Local AI Bridge SDK server."""

import base64
import hashlib
import html
import socket
import threading
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest

from local_ai_bridge.database import connect
from local_ai_bridge.web_mcp import clients, probe, tunnel
from public_edge import PublicEdge, free_port

API = "/api/v1/web-mcp"
CLIENTS = API + "/clients"
ORIGIN = "https://bridge.example.test"
CALLBACK = "https://oauth-redirect.googleusercontent.com/r/example"
VERIFIER = "V" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
)
RPC = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
LOCALHOST = "127.0.0.1"


@pytest.fixture
def web(admin, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    wid = admin.post("/api/v1/workspaces", json={"root": str(project)}).json()["id"]
    return {"label": "Personal AI", "workspace_ids": [wid]}


def share(admin, public_edge, **settings):
    started = public_edge.start(admin, **settings)
    assert started.status_code == 200, started.text
    return public_edge.upstream_client()


def add(admin, body):
    res = admin.post(CLIENTS, json=body)
    assert res.status_code == 201, res.text
    return res.json()


def authorize(http, pair, pin, base_path=""):
    params = {
        "client_id": pair["client_id"],
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "state": "opaque",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "resource": ORIGIN + base_path + "/mcp",
    }
    assert (
        http.get(
            f"{base_path}/authorize", params={**params, "redirect_uri": CALLBACK + ".evil/?to=x"}
        ).status_code
        == 400
    )
    assert (
        http.get(
            f"{base_path}/authorize", params={**params, "code_challenge_method": "plain"}
        ).status_code
        == 400
    )
    page = http.get(f"{base_path}/authorize", params=params)
    assert page.status_code == 200
    assert f'action="{base_path}/consent"' in page.text
    cookie = page.headers["set-cookie"].split(";")[0]
    assert "Secure" in page.headers["set-cookie"]
    headers = {"Cookie": cookie, "Origin": ORIGIN}
    assert (
        http.post(f"{base_path}/consent", headers=headers, data={"pair": "bad"}).status_code == 403
    )
    result = http.post(f"{base_path}/consent", headers=headers, data={"pair": pin})
    assert result.status_code == 200, result.text
    assert http.post(f"{base_path}/consent", headers=headers, data={"pair": pin}).status_code == 400
    location = html.unescape(result.text.split('href="')[1].split('"')[0])
    assert location.startswith(CALLBACK + "?")
    args = parse_qs(urlsplit(location).query)
    assert args["state"] == ["opaque"]
    return {
        "grant_type": "authorization_code",
        "code": args["code"][0],
        "code_verifier": VERIFIER,
        "client_id": pair["client_id"],
        "client_secret": pair["client_secret"],
        "redirect_uri": CALLBACK,
    }


def test_configured_and_generated_credentials(admin, web, settings):
    first = add(admin, web)
    assert len(first["client_id"]) > 8 and len(first["client_secret"]) >= 32
    custom = {"client_id": "ai-personal", "client_secret": "different-secret-" * 3}
    second = add(admin, {**web, **custom})
    assert second["client_secret"] == custom["client_secret"]
    assert second["client_id"] == custom["client_id"]
    for field in ("client_secret", "client_id"):
        assert admin.post(CLIENTS, json={**web, field: ""}).status_code == 422
        assert admin.post(CLIENTS, json={**web, field: custom[field]}).status_code == 422
        assert admin.post(CLIENTS, json={**web, field: None}).status_code == 422
        duplicate = {
            **web,
            "client_id": "another-id",
            "client_secret": "z" * 40,
            field: custom[field],
        }
        assert admin.post(CLIENTS, json=duplicate).status_code == 409
    assert custom["client_secret"].encode() not in settings.database.read_bytes()
    assert custom["client_secret"] not in admin.get("/api/v1/mcp/clients").text
    assert custom["client_secret"] not in admin.get("/api/v1/audit").text
    path = CLIENTS + "/" + second["id"]
    assert admin.post(path + "/setup").json() == custom
    assert admin.post("/api/v1/mcp/clients/" + second["id"] + "/rotate").status_code == 404
    assert admin.post(path + "/rotate", json={}).json()["client_secret"] != custom["client_secret"]


def test_ngrok_settings_protect_the_authtoken(admin, settings):
    authtoken = "testtoken" * 5
    saved = admin.put(
        API + "/settings",
        json={"domain": "https://lab-test.ngrok-free.dev/mcp", "authtoken": authtoken},
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["domain"] == "lab-test.ngrok-free.dev"
    assert saved.json()["token_source"] == "saved"
    assert "testtoken" not in saved.text
    assert authtoken.encode() not in settings.database.read_bytes()


def test_offline_endpoint_is_not_reported_ready(admin, web, tmp_path):
    add(admin, web)
    with PublicEdge(tmp_path / "edge", ORIGIN[8:]) as offline:
        pass
    failed = offline.start(admin)
    assert failed.status_code == 503
    detail = failed.json()["detail"]
    assert "ConnectError using system DNS, because public DNS did not answer" in detail
    assert not admin.get("/api/v1/status").json()["web_mcp"]["running"]
    assert admin.app.state.web_mcp.listener is None


def test_user_managed_tunnel_never_starts_agent(admin, web, public_edge):
    add(admin, web)
    body = {"domain": ORIGIN[8:], "provider": "external", "port": 8787}
    assert admin.put(API + "/settings", json=body).status_code == 422
    started = public_edge.start(admin)
    assert started.status_code == 200, started.text
    assert started.json()["running"] and started.json()["token_source"] is None
    hub = admin.app.state.web_mcp
    assert hub.listener.getsockname() == (LOCALHOST, public_edge.upstream_port)
    assert hub.session is None and hub.forwarder is None
    assert not admin.post(API + "/stop").json()["running"]


def probe_log(admin, event):
    logs = admin.get("/api/v1/logs", params={"search": event}).json()["entries"]
    return next(entry for entry in logs if entry["event"] == event)


def test_verify_full_mcp_roundtrip_and_failures(admin, web, public_edge):
    add(admin, web)
    with share(admin, public_edge, rate_limit=2) as http:
        assert public_edge.dns_queries == [(public_edge.host, "A")]
        assert probe_log(admin, "tunnel.probe_passed")["details"]["route"] == "public DNS"
        public = admin.app.state.web_mcp.public
        assert public.oauth.probe is None

        # Verify probe token cannot execute any MCP tool even if explicitly active.
        probe_token = public.oauth.start_probe()
        try:
            res = http.post(
                "/mcp",
                headers={"Authorization": f"Bearer {probe_token}"},
                json={
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "list_workspaces", "arguments": {}},
                },
            )
            assert res.status_code == 200
            assert res.json()["result"]["isError"] is True
        finally:
            public.oauth.clear_probe()
    assert admin.post(API + "/stop").status_code == 200

    # If the proxy strips Authorization, the authenticated MCP check must fail with a clear hint.
    public_edge.strip_authorization = True
    failed = public_edge.start(admin)
    assert failed.status_code == 503
    detail = failed.json()["detail"]
    assert "Authorization" in detail
    assert "ngrok" not in detail


def test_sharing_starts_when_this_pc_resolves_its_own_tailnet_address(admin, web, tmp_path):
    """Tailscale MagicDNS maps a Funnel hostname to this PC's 100.64.0.0/10 address.

    The numeric hostname makes the real system resolver return such an address.
    """
    add(admin, web)
    tailnet_address = "100.100.1.1"
    with PublicEdge(tmp_path / "edge", tailnet_address) as funnel:
        body = {"provider": "external", "domain": ORIGIN[8:], "port": funnel.upstream_port}
        assert admin.put(API + "/settings", json=body).status_code == 200
        with connect(admin.app.state.settings.database) as db:
            db.execute("UPDATE web_endpoint SET domain=?", (tailnet_address,))
        admin.app.state.web_mcp.probe_network = funnel.network

        started = admin.post(API + "/start")
        assert started.status_code == 200, started.text
        assert started.json()["running"] is True
        assert funnel.dns_queries == [(tailnet_address, "A")]
        assert probe_log(admin, "tunnel.probe_passed")["details"]["route"] == "public DNS"
        assert admin.post(API + "/stop").status_code == 200

        # Public DNS that still answers with a tailnet address means nothing is published.
        funnel.published_addresses = [tailnet_address]
        failed = admin.post(API + "/start")
        assert failed.status_code == 503
        assert "public DNS has no public address for this hostname" in failed.json()["detail"]
        assert admin.app.state.web_mcp.listener is None


def test_self_check_requires_a_certificate_for_the_public_hostname(admin, web, tmp_path):
    add(admin, web)
    # The certificate covers another hostname and the ingress address, but not the shared name.
    with PublicEdge(tmp_path / "edge", "other.example.test") as wrong_edge:
        wrong_edge.host = ORIGIN[8:]
        failed = wrong_edge.start(admin)
    assert failed.status_code == 503
    assert "ConnectError using public DNS" in failed.json()["detail"]
    assert wrong_edge.dns_queries == [(ORIGIN[8:], "A")] * 3


def test_self_check_survives_a_silent_resolver_and_a_slow_first_ingress(admin, web, public_edge):
    """A check that starts badly must still finish with a token that has not expired."""
    add(admin, web)
    with socket.create_server((LOCALHOST, 0)) as silent:
        dead_resolver = f"https://{LOCALHOST}:{silent.getsockname()[1]}/dns-query"
        network = replace(
            public_edge.network, resolvers=(dead_resolver, public_edge.resolver("/dns-query"))
        )
        public_edge.slow_requests = [6, 6]
        started = public_edge.start(admin, network=network)
    assert started.status_code == 200, started.text
    passed = probe_log(admin, "tunnel.probe_passed")["details"]
    assert passed == {"attempt": 3, "route": "public DNS"}


def test_each_self_check_attempt_gets_its_own_token_within_the_start_limit():
    pauses = (probe.ATTEMPTS - 1) * probe.PAUSE_SECONDS
    assert probe.ATTEMPTS * probe.ATTEMPT_SECONDS + pauses < tunnel.START_SECONDS


def test_self_check_asks_the_next_resolver_when_one_cannot_answer(admin, web, public_edge):
    add(admin, web)
    paths = ("/broken", "/dns-query")
    network = replace(
        public_edge.network, resolvers=tuple(public_edge.resolver(path) for path in paths)
    )
    public_edge.dns_status["/broken"] = 2  # SERVFAIL
    started = public_edge.start(admin, network=network)
    assert started.status_code == 200, started.text
    assert public_edge.dns_queries == [(public_edge.host, "A")] * 2
    assert admin.post(API + "/stop").status_code == 200

    # NXDOMAIN is a real answer, so it is reported without asking anyone else.
    public_edge.dns_status["/broken"] = 3
    public_edge.dns_queries.clear()
    failed = public_edge.start(admin, network=network)
    assert "no public address" in failed.json()["detail"]
    assert public_edge.dns_queries == [(public_edge.host, "A"), (public_edge.host, "AAAA")] * 3


def test_external_subpath_oauth_and_mcp_flow(admin, web, public_edge):
    pair = add(admin, web)
    base_path = "/apps/8788"
    external = {"domain": ORIGIN[8:], "provider": "external", "port": free_port()}
    for bad in [
        {"domain": "lab-test.ngrok-free.dev", "provider": "ngrok", "base_path": base_path},
        {**external, "base_path": "/.well-known/x"},
        {**external, "base_path": "/apps/../etc"},
    ]:
        assert admin.put(API + "/settings", json=bad).status_code == 422

    with share(admin, public_edge, base_path=base_path + "/") as http:
        status = admin.get("/api/v1/status").json()["web_mcp"]
        assert status["base_path"] == base_path
        assert status["url"] == f"{ORIGIN}{base_path}/mcp"
        assert http.post("/mcp", json=RPC).status_code == 404
        assert http.get("/.well-known/oauth-authorization-server").status_code == 404
        meta = http.get(f"/.well-known/oauth-authorization-server{base_path}").json()
        assert meta["issuer"] == ORIGIN + base_path
        assert meta["authorization_endpoint"] == ORIGIN + base_path + "/authorize"
        assert meta["token_endpoint"] == ORIGIN + base_path + "/token"
        assert meta["revocation_endpoint"] == ORIGIN + base_path + "/revoke"
        res_meta = http.get(f"/.well-known/oauth-protected-resource{base_path}/mcp").json()
        assert res_meta["resource"] == ORIGIN + base_path + "/mcp"
        assert res_meta["authorization_servers"] == [ORIGIN + base_path]

        pin = admin.post(CLIENTS + "/" + pair["id"] + "/setup").json()["pairing_code"]
        form = authorize(http, pair, pin, base_path=base_path)
        tokens = http.post(f"{base_path}/token", data=form).json()
        listed = http.post(
            f"{base_path}/mcp",
            json=RPC,
            headers={"Authorization": "Bearer " + tokens["access_token"]},
        )
        assert listed.status_code == 200, listed.text
        assert len(listed.json()["result"]["tools"]) == 8

    assert admin.post(API + "/stop").status_code == 200
    assert admin.get("/api/v1/status").json()["web_mcp"]["linked"] == [pair["id"]]
    moved = admin.put(API + "/settings", json={**external, "base_path": "/apps/8789"})
    assert moved.status_code == 200
    assert not admin.get("/api/v1/status").json()["web_mcp"]["linked"]


def test_persistent_domain_and_sessions(admin, web, settings, public_edge):
    pair = add(admin, web)
    for domain in [
        "localhost",
        LOCALHOST,
        "x.ngrok.app.evil.org",
        "http://x.ngrok.app",
        "someone@x.ngrok.app",
        "a.ngrok-free.dev/other",
    ]:
        assert admin.put(API + "/settings", json={"domain": domain}).status_code == 422
    with share(admin, public_edge) as http:
        assert admin.put(API + "/settings", json={"domain": "other.ngrok.app"}).status_code == 409
        pin = admin.post(CLIENTS + "/" + pair["id"] + "/setup").json()["pairing_code"]
        data = authorize(http, pair, pin)
        tokens = http.post("/token", data=data).json()
    assert admin.post(API + "/stop").status_code == 200
    for value in [tokens["access_token"], tokens["refresh_token"]]:
        assert value.encode() not in settings.database.read_bytes()
    with share(admin, public_edge) as http:
        response = http.post(
            "/mcp", json=RPC, headers={"Authorization": "Bearer " + tokens["access_token"]}
        )
        assert response.status_code == 200
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
        assert (
            http.post(
                "/token", data=form, auth=(pair["client_id"], pair["client_secret"])
            ).status_code
            == 200
        )
    admin.post(API + "/stop")
    other = {"domain": "other.example.test", "provider": "external"}
    assert admin.put(API + "/settings", json=other).status_code == 200
    assert not admin.get("/api/v1/status").json()["web_mcp"]["linked"]


def test_oauth_connector(admin, web, public_edge):
    pair = add(admin, web)
    second = add(admin, {**web, "label": "Second"})
    with share(admin, public_edge) as http:
        assert http.get("/api/v1/status").status_code == 404
        assert http.get("/v1/models").status_code == 404
        assert http.post("/register").status_code == 404
        assert http.get("/authorize", headers={"Host": "wrong.example.test"}).status_code == 403
        assert http.get("/authorize", headers={"X-Forwarded-Proto": "http"}).status_code == 403
        meta = http.get("/.well-known/oauth-authorization-server").json()
        assert "registration_endpoint" not in meta
        assert meta["issuer"] == ORIGIN
        assert meta["token_endpoint"] == ORIGIN + "/token"
        assert "resource_metadata" in http.post("/mcp", json=RPC).headers["www-authenticate"]
        assert (
            http.get("/.well-known/oauth-protected-resource/mcp").json()["resource"]
            == ORIGIN + "/mcp"
        )

        def login(obj):
            setup = admin.post(CLIENTS + "/" + obj["id"] + "/setup").json()
            form = authorize(http, obj, setup["pairing_code"])
            for bad in (
                {"client_secret": ""},
                {"client_secret": "wrong"},
                {"code_verifier": "W" * 64},
                {"resource": "https://untrusted.example/mcp"},
                {"redirect_uri": CALLBACK + "2"},
            ):
                assert http.post("/token", data={**form, **bad}).status_code in (400, 401)
            res = http.post("/token", data=form)
            assert res.status_code == 200, res.text
            assert http.post("/token", data=form).status_code == 400
            return res.json()

        tokens = login(pair)
        other = login(second)
        assert set(admin.get("/api/v1/status").json()["web_mcp"]["linked"]) == {
            pair["id"],
            second["id"],
        }

        def tools(token):
            return http.post("/mcp", json=RPC, headers={"Authorization": "Bearer " + token})

        assert tools(pair["client_secret"]).status_code == 401
        assert len(tools(tokens["access_token"]).json()["result"]["tools"]) == 8
        wid = web["workspace_ids"][0]
        admin.patch(
            "/api/v1/workspaces/" + wid, json={"read_only": False, "exclusions": []}
        ).raise_for_status()
        policy = {
            "workspace_ids": [wid],
            "write_mode": "ask",
            "command_mode": "ask",
            "admin_mode": "ask",
            "browser_mode": "ask",
            "normal_cli_tier": "full",
            "admin_cli_tier": "full",
            "tier_workspaces": "read_write",
        }
        admin.put(
            "/api/v1/mcp/clients/" + pair["id"] + "/permissions", json=policy
        ).raise_for_status()
        names = {t["name"] for t in tools(tokens["access_token"]).json()["result"]["tools"]}
        assert (
            len(names) == 16
            and {
                "run_admin_command",
                "run_powershell",
                "browser_task",
                "request_feature",
                "report_bug",
            }
            <= names
        )
        assert len(tools(other["access_token"]).json()["result"]["tools"]) == 8
        assert http.post("/v1/mcp", json=RPC).status_code == 404
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
        basic = (pair["client_id"], pair["client_secret"])
        fresh = http.post("/token", data=form, auth=basic)
        assert fresh.status_code == 200, fresh.text
        assert tools(tokens["access_token"]).status_code == 401
        assert http.post("/token", data=form, auth=basic).status_code == 400
        assert tools(fresh.json()["access_token"]).status_code == 200
        assert admin.post(CLIENTS + "/" + pair["id"] + "/rotate", json={}).status_code == 200
        assert tools(fresh.json()["access_token"]).status_code == 401
        assert tools(other["access_token"]).status_code == 200
        assert admin.delete("/api/v1/mcp/clients/" + second["id"]).status_code == 204
        assert tools(other["access_token"]).status_code == 401
    assert admin.post(API + "/stop").json()["running"] is False


def test_tunnel_status_snapshot_handles_concurrent_close(admin, web, public_edge):
    add(admin, web)
    hub = admin.app.state.web_mcp
    stop = threading.Event()
    snapshots = []
    errors = []

    def poll():
        try:
            while not stop.is_set():
                status = hub.status()
                snapshots.append((status["running"], status["url"] is not None))
        except Exception as exc:
            errors.append(exc)

    readers = [threading.Thread(target=poll) for _ in range(3)]
    for reader in readers:
        reader.start()
    try:
        for _ in range(3):
            assert public_edge.start(admin).status_code == 200
            assert admin.post(API + "/stop").status_code == 200
    finally:
        stop.set()
        for reader in readers:
            reader.join(timeout=5)
    assert not errors
    assert set(snapshots) == {(True, True), (False, False)}


def test_local_token_handles_null_agent_in_ngrok_yml(monkeypatch, tmp_path):
    monkeypatch.delenv("NGROK_AUTHTOKEN", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    cfg = tmp_path / "ngrok" / "ngrok.yml"
    cfg.parent.mkdir(parents=True)

    cfg.write_text("agent: null\nauthtoken: top-level-secret-token\n", encoding="utf-8")
    assert clients.local_token() == "top-level-secret-token"

    cfg.write_text("- not-a-mapping\n", encoding="utf-8")
    assert clients.local_token() is None

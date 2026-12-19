from local_ai_bridge.mcp_server.approvals import Action
from local_ai_bridge.mcp_server.cli_policy import DEFAULT_CLI_RULES, allow_cli_command
from local_ai_bridge.web_mcp.oauth import allowed_callback


def _url(parts, path):
    return "https://" + ".".join(parts) + path


def test_multi_ai_oauth_callbacks():
    for parts, path in [
        (("oauth-redirect", "googleusercontent", "com"), "/r/abc123"),
        (("claude", "ai"), "/api/mcp/auth_callback"),
        (("claude", "com"), "/api/mcp/auth_callback"),
        (("chatgpt", "com"), "/connector_platform_oauth_redirect"),
        (("platform", "openai", "com"), "/apps-manage/oauth"),
        (("www", "perplexity", "ai"), "/api/mcp/auth_callback"),
        (("vscode", "dev"), "/redirect"),
    ]:
        assert allowed_callback(_url(parts, path))
    assert not allowed_callback(_url(("claude", "ai", "evil", "com"), "/api/mcp/auth_callback"))
    custom = _url(("custom", "ai"), "/oauth/cb")
    assert not allowed_callback(custom)
    assert allowed_callback(custom, (custom,))


def test_full_cli_tier_enforces_deny_rules():
    assert allow_cli_command("full", "pytest -q", "normal", DEFAULT_CLI_RULES) is True
    assert allow_cli_command("full", "rm -rf C:\\Temp\\demo", "normal", DEFAULT_CLI_RULES) is False
    assert allow_cli_command("full", "shutdown /r /t 0", "normal", DEFAULT_CLI_RULES) is False
    assert allow_cli_command("full", "format-volume D:", "admin", DEFAULT_CLI_RULES) is False
    custom = [
        {"effect": "deny", "target": "normal", "match_type": "starts_with", "pattern": "git push"}
    ]
    assert allow_cli_command("full", "git push origin main", "normal", custom) is False
    assert allow_cli_command("full", "git push origin main", "admin", custom) is True
    assert allow_cli_command("full", "git status", "normal", custom) is True


def test_active_grants_panel_endpoints_and_granular_revoke(admin, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    wid = admin.post("/api/v1/workspaces", json={"root": str(project)}).json()["id"]
    client_id = admin.post(
        "/api/v1/mcp/remote-identities",
        json={"label": "GrantsClient", "workspace_ids": [wid], "write_mode": "ask"},
    ).json()["id"]

    approvals = admin.app.state.web_mcp.service.approvals
    approvals.grant_session(client_id, "mcp:sess-1", "write")
    approvals.grant_session(client_id, "mcp:sess-1", "command")

    action = Action(client_id, wid, "write_file", "demo.txt", "hello", None)
    pending = approvals.require(
        action, "v1", category="write", session_key="mcp:sess-1", session_scoped=True
    )
    ticket_id = pending["approval_id"]
    decided = admin.post(f"/api/v1/mcp/approvals/{ticket_id}", json={"decision": "once"})
    assert decided.status_code == 200

    grants = admin.get("/api/v1/mcp/grants").json()
    assert len(grants["session_grants"]) == 2
    assert {g["category"] for g in grants["session_grants"]} == {"write", "command"}
    assert all(g["session_scoped"] is True for g in grants["session_grants"])
    assert len(grants["one_time_approvals"]) == 1
    assert grants["one_time_approvals"][0]["id"] == ticket_id
    assert grants["one_time_approvals"][0]["tool"] == "write_file"

    # Revoke only the command category; write must remain.
    res = admin.delete(f"/api/v1/mcp/clients/{client_id}/session-grants/command")
    assert res.status_code == 204
    grants = admin.get("/api/v1/mcp/grants").json()
    assert [g["category"] for g in grants["session_grants"]] == ["write"]

    # Cancel the unconsumed one-time approval.
    cancel = admin.delete(f"/api/v1/mcp/approvals/{ticket_id}")
    assert cancel.status_code == 204
    assert admin.delete(f"/api/v1/mcp/approvals/{ticket_id}").status_code == 404
    grants = admin.get("/api/v1/mcp/grants").json()
    assert grants["one_time_approvals"] == []


def test_session_and_forever_decisions_do_not_leave_one_time_tickets(admin, tmp_path):
    project = tmp_path / "proj2"
    project.mkdir()
    wid = admin.post("/api/v1/workspaces", json={"root": str(project)}).json()["id"]
    client_id = admin.post(
        "/api/v1/mcp/remote-identities",
        json={
            "label": "NoGhostTickets",
            "workspace_ids": [wid],
            "write_mode": "ask",
            "command_mode": "ask",
            "normal_cli_tier": "full",
        },
    ).json()["id"]
    approvals = admin.app.state.web_mcp.service.approvals

    t_sess = approvals.require(
        Action(client_id, wid, "write_file", "a.txt", "1", None),
        "v1",
        category="write",
        session_key="mcp:s-ghost",
        session_scoped=True,
    )["approval_id"]
    assert (
        admin.post(f"/api/v1/mcp/approvals/{t_sess}", json={"decision": "session"}).status_code
        == 200
    )
    grants = admin.get("/api/v1/mcp/grants").json()
    assert grants["one_time_approvals"] == []
    assert [g["category"] for g in grants["session_grants"]] == ["write"]

    t_forever = approvals.require(
        Action(client_id, wid, "run_powershell", ".", None, "echo hi"),
        "v1",
        category="command",
        session_key="mcp:s-ghost",
        session_scoped=True,
    )["approval_id"]
    assert (
        admin.post(f"/api/v1/mcp/approvals/{t_forever}", json={"decision": "forever"}).status_code
        == 200
    )
    grants = admin.get("/api/v1/mcp/grants").json()
    assert grants["one_time_approvals"] == []

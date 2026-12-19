"""Secrets that reach the activity log, checked by reading the file real requests wrote."""

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from local_ai_bridge.activity_log import redact_text

KEY_BODY = "MIIEowIBAAKCAQEAunmistakableKeyMaterial" * 40
KEY = f"-----BEGIN RSA PRIVATE KEY-----\n{KEY_BODY}\n-----END RSA PRIVATE KEY-----\n"
TYPED = "correct horse battery"


@pytest.fixture
def call(admin, tmp_path_factory):
    # A folder named after the test would contain words such as "private_keys", which are guarded.
    root = tmp_path_factory.mktemp("project")
    workspace = admin.post(
        "/api/v1/workspaces", json={"root": str(root), "read_only": False}
    ).json()["id"]
    modes = {f"{name}_mode": "ask" for name in ("write", "command", "browser")}
    client = admin.post(
        "/api/v1/mcp/remote-identities",
        json={
            "label": "Privacy",
            "workspace_ids": [workspace],
            "tier_workspaces": "read_write",
            "normal_cli_tier": "full",
            **modes,
        },
    ).json()["id"]
    service = admin.app.state.web_mcp.service

    def run(tool, **arguments):
        return service._call(
            client, tool, {"workspace_id": workspace, **arguments}, "mcp:privacy", True
        )

    return run


def log_text(admin):
    path = admin.app.state.settings.log_file
    text = path.read_text(encoding="utf-8")
    for line in text.splitlines():
        json.loads(line)
    # The Logs page must be able to load whatever was written.
    assert admin.get("/api/v1/logs").status_code == 200
    return text


def test_private_keys_longer_than_the_preview_never_reach_the_log(admin, call):
    call("write_file", path="id.txt", content="note\n" + KEY)
    call("edit_file", path="id.txt", old_text=KEY, new_text="x" + KEY)
    # One half of a key, from either side of a cut.
    call("edit_file", path="id.txt", old_text=KEY[:900], new_text=KEY[-900:])
    call("run_powershell", command=f"Set-Content id.txt '{KEY}'")
    call("run_powershell", command="Write-Output " + "x" * 90 + KEY)
    text = log_text(admin)
    assert "tool.write_file" in text and "tool.edit_file" in text
    assert "KeyMaterial" not in text
    assert "[REDACTED PRIVATE KEY]" in text


def test_text_typed_into_web_pages_is_logged_by_length_only(admin, call):
    steps = [{"action": "fill", "selector": "#password", "text": TYPED}]
    ticket = call("browser_task", url="https://example.test/", steps=steps)
    assert ticket["status"] == "pending"
    shown = admin.get("/api/v1/mcp/approvals").json()[0]
    assert TYPED in shown["command"]  # The owner still sees what would be typed.
    decided = admin.post(
        f"/api/v1/mcp/approvals/{ticket['approval_id']}", json={"decision": "deny"}
    )
    assert decided.status_code == 200
    # Rejected input is quoted in validation errors, so those must not be copied either.
    call("browser_task", url="https://example.test/", steps=[{**steps[0], "action": TYPED}])
    call("browser_task", url="https://example.test/", steps=[{**steps[0], "extra": TYPED}])
    call("browser_task", url="https://example.test/", steps=TYPED)
    call("read_file", path="a.txt", password=TYPED)
    text = log_text(admin)
    assert "approval.browser_task" in text
    assert f'"text_chars":{len(TYPED)}' in text
    assert "#password" in text
    assert TYPED not in text


def test_credentials_in_addresses_commands_and_files_are_redacted(admin, call):
    secret = "hunter2hunter2"
    call("browser_task", url=f"https://example.test/cb?code={secret}&access_token={secret}")
    call("browser_task", url=f"https://name:{secret}@example.test/")
    call("run_powershell", command=f"tool --password {secret}")
    call("run_powershell", command=f"$env:API_KEY = '{secret}'")
    call("write_file", path="settings.txt", content=f'DB_PASSWORD={secret}\n"token": "{secret}"')
    text = log_text(admin)
    assert text.count("[REDACTED]") >= 6
    assert secret not in text


def test_redaction_keeps_ordinary_text_and_stays_fast_on_hostile_text():
    for text in ("git log --oneline", "Set-Content a.txt 'hello world'", "http://127.0.0.1:8787/x"):
        assert redact_text(text) == text
    for hostile in ("a-" * 200_000, "-----BEGIN " * 50_000, "a.b:" * 100_000, "token " * 80_000):
        assert len(redact_text(hostile)) < 3000


def test_secrets_are_removed_however_they_are_quoted_or_cut():
    for text in (
        r'{"password":"a\"KEEPOUT","next":1}',
        "Set-Thing -Password 'a''KEEPOUT'",
        '$env:API_KEY = "a""KEEPOUT"',
        r"$env:API_KEY = 'C:\KEEPOUT\\'",
        'password="KEEPOUT never closed',
        "token=KEEPOUT",
        "--client-secret KEEPOUT",
    ):
        assert "KEEPOUT" not in redact_text(text), text
    assert '"next":1' in redact_text(r'{"password":"a\"b","next":1}')

    # A limit of 200 reads 2,000 characters. Each secret here starts before that and ends after.
    secret = "KEEPOUT" * 600
    for text in (
        f"https://name:{secret}@example.test/",
        f"Bearer {secret}",
        f'password="{secret}"',
        f"{secret}\n-----END PRIVATE KEY-----",
        f"-----BEGIN PRIVATE KEY-----\n{secret}",
        # The first secret shrinks, which moves the cut into the part that is kept.
        "Bearer " + "x" * 1984 + " Bearer KEEPOUT" + "y" * 50,
        "Bearer " + "x" * 1970 + " https://name:KEEPOUT" + "y" * 50 + "@example.test/",
    ):
        assert "KEEP" not in redact_text(text, 200), text[:80]
    long_path = redact_text("/" + "z" * 6000, 200)
    assert long_path == "/" + "z" * 199 + "... (6001 chars)"


def test_hostile_text_is_logged_quickly(admin, call):
    """Long repeats that make a pattern start over at every character."""
    hostile = [
        "-" * 200_000,
        "a-" * 100_000,
        "- " * 100_000,
        "token" * 40_000,
        "token" + " " * 200_000,
        "--token " * 25_000,
        'password="' + '\\"' * 100_000,
        "://a:" * 40_000,
        "Bearer " * 28_000,
        "PRIVATE KEY" + "-----BEGIN " * 18_000,
        "PRIVATE KEY" + "-----END " * 22_000,
    ]
    for text in hostile:
        started = time.perf_counter()
        redact_text(text, 200)
        redact_text(text)
        assert time.perf_counter() - started < 1, text[:20]

    started = time.perf_counter()
    # Too large to be written, but the refused call is still logged.
    assert call("write_file", path="dashes.txt", content="-" * 200_000).isError
    assert time.perf_counter() - started < 2
    assert '"content_chars":200000' in log_text(admin)


def test_half_a_surrogate_pair_is_logged_and_readable(admin, call):
    call("search_text", query="\ud800")
    call("read_file", path="bad\udfff.txt")
    text = log_text(admin)
    assert "tool.search_text" in text
    assert "ud800" in text and "udfff" in text


def test_rejected_public_requests_write_bounded_log_entries(admin, public_edge, tmp_path):
    root = tmp_path / "shared"
    root.mkdir()
    workspace = admin.post("/api/v1/workspaces", json={"root": str(root)}).json()["id"]
    body = {"label": "Edge", "workspace_ids": [workspace]}
    assert admin.post("/api/v1/web-mcp/clients", json=body).status_code == 201
    started = public_edge.start(admin)
    assert started.status_code == 200, started.text
    log = admin.app.state.settings.log_file
    long = "z" * 6000
    noisy = {"User-Agent": long, "X-Forwarded-For": long}
    with public_edge.upstream_client() as http:
        for send in (
            lambda: http.post("/mcp", headers=noisy, json={}),
            lambda: http.get("/" + long, headers=noisy),
            lambda: http.get("/authorize", params={"client_id": long, "redirect_uri": long}),
        ):
            before = log.stat().st_size
            assert send().status_code in (400, 401, 404)
            assert 0 < log.stat().st_size - before < 2500


def test_path_check_reads_the_frontend_and_refuses_to_skip_installers(tmp_path):
    script = Path(__file__).parents[2] / "scripts" / "check_private_paths.py"

    def check(*arguments, **environment):
        base = {"SYSTEMROOT": "C:\\Windows", "PATH": "", "USERPROFILE": "C:\\Users\\sample-person"}
        names = {"USERNAME": "sample-person", "COMPUTERNAME": "SAMPLE-PC"}
        programs = {"PROGRAMFILES": str(tmp_path)}
        return subprocess.run(
            [sys.executable, str(script), *map(str, arguments)],
            env={**base, **names, **programs, **environment},
            capture_output=True,
            text=True,
            check=False,
        )

    frontend = tmp_path / "dist"
    frontend.mkdir()
    (frontend / "index.js").write_text("const a = 1")
    assert check(frontend).returncode == 0
    (frontend / "index.js").write_text('const a = "C:/Users/sample-person/project"')
    assert check(frontend).returncode != 0

    installer = tmp_path / "App-setup.exe"
    installer.write_bytes(b"installer")
    for arguments in ([installer], ["--check-tools"]):
        refused = check(*arguments)
        assert refused.returncode != 0
        assert "7-Zip is required" in refused.stderr

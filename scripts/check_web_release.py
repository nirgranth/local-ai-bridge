"""Opt-in public ngrok check with two release payloads and a disposable database."""

import argparse
import base64
import hashlib
import html
import json
import os
import secrets
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

API = "/api/v1/web-mcp"
CALLBACK = "https://oauth-redirect.googleusercontent.com/r/local-test"


def local_temp_dir():
    parts = [part.casefold() for part in Path(tempfile.gettempdir()).resolve().parts]
    if "appdata" in parts:
        index = parts.index("appdata")
        if parts[index + 1 : index + 3] != ["local", "temp"]:
            local_temp = (
                Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "Temp"
            )
            local_temp.mkdir(parents=True, exist_ok=True)
            return str(local_temp.resolve())
    return None


@contextmanager
def service(binary, data):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LAB_")}
    with subprocess.Popen(
        [str(binary.resolve()), "0"],
        env={**env, "LAB_DATA_DIR": str(data)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as child:
        try:
            assert json.loads(child.stdout.readline())["ready"]

            def request(path, method="GET", body=None):
                payload = json.dumps({"path": path, "method": method, "body": body})
                child.stdin.write(payload.encode() + b"\n")
                child.stdin.flush()
                result = json.loads(child.stdout.readline())
                if "error" in result:
                    raise RuntimeError(path + " " + result["error"])
                return result["result"]

            yield request
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
        assert child.returncode == 0


def authorize(http, pair, pin):
    origin = str(http.base_url).rstrip("/")
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    state = secrets.token_urlsafe(24)
    page = http.get(
        "/authorize",
        params={
            "client_id": pair["client_id"],
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": origin + "/mcp",
        },
    )
    assert page.status_code == 200 and "__Host-lab-session" in page.cookies
    response = http.post("/consent", headers={"Origin": origin}, data={"pair": pin})
    assert response.status_code == 200
    # Parse the callback locally. This test never navigates to Google.
    url = html.unescape(response.text.split('href="')[1].split('"')[0])
    assert url.startswith(CALLBACK + "?")
    args = parse_qs(urlsplit(url).query)
    assert args["state"] == [state]
    res = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": args["code"][0],
            "code_verifier": verifier,
            "client_id": pair["client_id"],
            "client_secret": pair["client_secret"],
            "redirect_uri": CALLBACK,
        },
    )
    assert res.status_code == 200
    return res.json()


def read_demo(http, token, wid, word):
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
    response = http.post(
        "/mcp",
        headers=headers,
        json={
            "id": 1,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"workspace_id": wid, "path": "hello.txt"},
            },
        },
    )
    assert response.status_code == 200 and word in response.text
    assert not response.json()["result"].get("isError")


def check(first, second, domain):
    with (
        tempfile.TemporaryDirectory(prefix="LAB-release-", dir=local_temp_dir()) as root,
        httpx.Client(
            base_url="https://" + domain, timeout=15, trust_env=False, follow_redirects=False
        ) as http,
    ):
        data = Path(root) / "state"
        project = Path(root) / "Demo"
        project.mkdir()
        word = secrets.token_hex(12)
        (project / "hello.txt").write_text(word, encoding="utf-8")
        with service(first, data) as request:
            workspace = request(
                "/api/v1/workspaces", "POST", {"root": str(project.resolve()), "read_only": True}
            )
            wid = workspace["id"]
            pair = request(
                API + "/clients", "POST", {"label": "Disposable", "workspace_ids": [wid]}
            )
            request(API + "/settings", "PUT", {"domain": domain, "provider": "ngrok"})
            url = request(API + "/start", "POST")["url"]
            assert url == "https://" + domain + "/mcp"
            assert http.get("/api/v1/status").status_code == 404
            assert http.get("/v1/models").status_code == 404
            assert http.get("/v1/usage").status_code == 404
            assert http.post("/v1/mcp", json={}).status_code == 404
            setup = API + "/clients/" + pair["id"] + "/setup"
            tokens = authorize(http, pair, request(setup, "POST")["pairing_code"])
            headers = {
                "Authorization": "Bearer " + tokens["access_token"],
                "Accept": "application/json, text/event-stream",
            }
            rpc = {"id": 1, "jsonrpc": "2.0", "method": "tools/list", "params": {}}
            tools = http.post("/mcp", headers=headers, json=rpc).json()["result"]["tools"]
            assert {t["name"] for t in tools} == {
                "list_workspaces",
                "request_feature",
                "report_bug",
                "list_directory",
                "get_project_summary",
                "read_file",
                "search_files",
                "search_text",
            }
            read_demo(http, tokens["access_token"], wid, word)
            print(
                "PASS first payload, public discovery, OAuth, file read and private route isolation"
            )
            request(API + "/stop", "POST")
        time.sleep(2)
        with service(second, data) as request:
            saved = request("/api/v1/status")["web_mcp"]
            assert not saved["running"] and saved["domain"] == domain
            assert request(setup, "POST")["client_secret"] == pair["client_secret"]
            assert request(API + "/start", "POST")["url"] == url
            read_demo(http, tokens["access_token"], wid, word)
            fresh = http.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tokens["refresh_token"],
                    "client_id": pair["client_id"],
                    "client_secret": pair["client_secret"],
                },
            )
            assert fresh.status_code == 200
            token = fresh.json()["access_token"]
            read_demo(http, token, wid, word)
            request("/api/v1/mcp/clients/" + pair["id"], "DELETE")
            assert (
                http.post("/mcp", headers={"Authorization": "Bearer " + token}, json={}).status_code
                == 401
            )
            request(API + "/stop", "POST")
            print(
                "PASS second payload, same domain, saved pair, read, refresh, revocation and stop"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-ngrok-domain", required=True)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    from local_ai_bridge.web_mcp.clients import Endpoint

    check(args.first, args.second, Endpoint(domain=args.live_ngrok_domain).domain)

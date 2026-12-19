import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx


def check_clients(http, request, project):
    assert http.post("/v1/mcp").status_code == 404
    assert http.post("/mcp").status_code == 404
    assert http.get("/v1/models").status_code == 401
    result = request("/api/v1/workspaces", "POST", {"root": str(project), "read_only": False})
    assert "result" in result, (project, project.exists(), result.get("error"))
    workspace = result["result"]
    pair = request(
        "/api/v1/web-mcp/clients",
        "POST",
        {
            "label": "Browser",
            "workspace_ids": [workspace["id"]],
            "tier_workspaces": "read_write",
            "write_mode": "ask",
            "normal_cli_tier": "read_only",
            "command_mode": "ask",
        },
    )["result"]
    assert pair["client_id"] and pair["client_secret"]
    sample_token = "sample-ngrok-token-0123456789abcdef"
    saved = request(
        "/api/v1/web-mcp/settings",
        "PUT",
        {"provider": "ngrok", "domain": "demo.ngrok-free.dev", "authtoken": sample_token},
    )["result"]
    assert saved["domain"] == "demo.ngrok-free.dev" and not saved["running"]
    assert saved["token_source"] == "saved" and sample_token not in str(saved)
    details = request("/api/v1/web-mcp/clients/" + pair["id"] + "/setup", "POST")["result"]
    assert details["client_secret"] == pair["client_secret"] and "url" not in details
    uac = request("/api/v1/system/uac")["result"]
    assert uac["mode"] == "portable"
    request("/api/v1/mcp/clients/" + pair["id"], "DELETE")
    request("/api/v1/workspaces/" + workspace["id"], "DELETE")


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


def check_service(command: list[str]) -> None:
    temp_dir = local_temp_dir()
    with (
        tempfile.TemporaryDirectory(dir=temp_dir) as data,
        tempfile.TemporaryDirectory(dir=temp_dir) as project,
    ):
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LAB_")}
        with subprocess.Popen(
            [*command, "0"],
            env={**env, "LAB_DATA_DIR": data},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as child:
            try:
                hello = json.loads(child.stdout.readline() or b"{}")
                assert hello.get("ready"), hello.get("error", "Startup failed")
                port = hello["port"]

                def request(path, method="GET", body=None):
                    frame = json.dumps({"method": method, "path": path, "body": body})
                    child.stdin.write(frame.encode() + b"\n")
                    child.stdin.flush()
                    return json.loads(child.stdout.readline())

                for path in [
                    "https://example.org",
                    "//example.org",
                    "/api/v1/../status",
                    "/api/v1/./status",
                    "/api/v1/%2e",
                    "/v1/models",
                    "/mcp",
                ]:
                    assert request(path) == {"error": "Invalid management route."}
                assert "error" in request("/api/v1/workspaces", "TRACE")
                missing = request(
                    "/api/v1/mcp/clients/00000000-0000-4000-8000-000000000000", "DELETE"
                )
                assert missing == {"error": "Active client not found"}
                status = request("/api/v1/status")["result"]
                assert status["port"] == port and status["host"] == "127.0.0.1"
                assert (Path(data) / "admin.dpapi").exists()
                assert (Path(data) / "bridge.sqlite3").exists()
                with httpx.Client(
                    base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=15
                ) as http:
                    assert http.get("/health").status_code == 200
                    assert http.get("/api/v1/status").status_code == 401
                    check_clients(http, request, Path(project).resolve())
                backup = request("/api/v1/backup", "POST")["result"]
                assert Path(backup["path"]).is_file()
                child.stdin.close()
                assert child.wait(timeout=10) == 0
                with subprocess.Popen(
                    [*command, "0"],
                    env={**env, "LAB_DATA_DIR": data},
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                ) as child:
                    assert json.loads(child.stdout.readline())["ready"]
                    web = request("/api/v1/status")["result"]["web_mcp"]
                    assert web["domain"] == "demo.ngrok-free.dev" and not web["running"]
                    child.stdin.close()
                    assert child.wait(timeout=10) == 0
            finally:
                if child.poll() is None:
                    child.kill()
        print("Passed desktop startup, management, MCP, UAC, backup and shutdown checks.")


if __name__ == "__main__":
    check_service(sys.argv[1:])

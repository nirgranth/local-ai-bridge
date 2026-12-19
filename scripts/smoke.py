import json
import os
import tempfile
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from local_ai_bridge.config import Settings
from local_ai_bridge.security import read_token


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


def check() -> None:
    settings = Settings()
    api = "/api/v1"
    workspaces = api + "/workspaces"
    headers = {}

    def request(method: str, path: str, expected: int, data: dict | None = None):
        conn = HTTPConnection(settings.host, settings.port, timeout=5)
        try:
            body = json.dumps(data) if data is not None else None
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            if response.status != expected:
                raise RuntimeError(f"{method} {path} expected {expected}, got {response.status}")
            content = response.read()
            return json.loads(content) if content else None
        finally:
            conn.close()

    if request("GET", "/health", 200) != {"status": "ok"}:
        raise RuntimeError("Unexpected health response")
    request("GET", api + "/status", 401)
    print("PASS  Public health and protected management")
    headers.update(
        {
            "Authorization": "Bearer " + read_token(settings.token_file),
            "Content-Type": "application/json",
        }
    )
    status = request("GET", api + "/status", 200)
    if status["host"] != settings.host or status["database"] != "ready":
        raise RuntimeError("Unexpected service status")
    print(
        f"PASS  Local AI Bridge {status['version']} at "
        f"{settings.host}:{settings.port}, SQLite ready"
    )
    with tempfile.TemporaryDirectory(dir=local_temp_dir()) as folder:
        demo = Path(folder) / "SmokeWorkspace"
        demo.mkdir()
        ws = request("POST", workspaces, 201, {"root": str(demo.resolve()), "read_only": True})
        path = workspaces + "/" + ws["id"]
        try:
            if ws not in request("GET", workspaces, 200):
                raise RuntimeError("Workspace missing from list")
            updated = request("PATCH", path, 200, {"read_only": False, "exclusions": ["tmp"]})
            if updated["read_only"] is not False:
                raise RuntimeError("Workspace update failed")
        finally:
            request("DELETE", path, 204)
        if any(w["id"] == ws["id"] for w in request("GET", workspaces, 200)):
            raise RuntimeError("Workspace still listed after removal")
    print("PASS  Created, listed, updated and removed a temporary workspace")


if __name__ == "__main__":
    try:
        check()
    except (OSError, HTTPException, RuntimeError, ValueError, KeyError) as exc:
        raise SystemExit(
            f"FAIL  {exc}\nCheck that Local AI Bridge is running with the same settings."
        ) from None

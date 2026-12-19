"""Desktop-only entry point. All management calls stay on the inherited pipes."""

import asyncio
import json
import re
import socket
import sys

import httpx
import uvicorn
from fastapi import FastAPI

from local_ai_bridge.config import Settings
from local_ai_bridge.main import create_app

# No URLs, dot segments, escapes, alternate separators or header control.
ROUTE = re.compile(
    r"(?:/health|/api/v1(?:/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)+)(?:\?[a-zA-Z0-9_%+&=.-]+)?"
)
METHODS = {"GET", "POST", "PATCH", "PUT", "DELETE"}
MAX_FRAME = 1024 * 1024


def reply(**fields) -> None:
    print(json.dumps(fields, ensure_ascii=True, allow_nan=False), flush=True)


async def dispatch(client: httpx.AsyncClient, raw: bytes) -> None:
    try:
        request = json.loads(raw)
        method, path = request["method"], request["path"]
        if method not in METHODS or not ROUTE.fullmatch(path):
            reply(error="Invalid management route.")
            return
        async with asyncio.timeout(90):
            response = await client.request(method, path, json=request.get("body"))
        if response.is_success:
            reply(result=response.json() if response.content else None)
        else:
            detail = response.json().get("detail")
            reply(error=detail if isinstance(detail, str) else f"HTTP {response.status_code}")
    except TimeoutError:
        reply(error="Management request timed out.")
    except Exception:
        # Never return raw exceptions, request data or headers to the UI.
        reply(error="Management request failed.")


async def control(server: uvicorn.Server, app: FastAPI, port: int) -> None:
    while not server.started:
        await asyncio.sleep(0.05)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=f"http://127.0.0.1:{port}",
        headers={"Authorization": "Bearer " + app.state.admin_token.decode("ascii")},
        follow_redirects=False,
        trust_env=False,
    ) as client:
        reply(ready=True, port=port)
        while raw := await asyncio.to_thread(sys.stdin.buffer.readline, MAX_FRAME + 1):
            if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                break
            await dispatch(client, raw)


async def run(port: int) -> None:
    # Smoke tests pass zero so Windows allocates a free port without a race.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            listener.bind(("127.0.0.1", port))
        except OSError:
            reply(error="Port unavailable. Stop the other server or choose another port.")
            return
        host, port = listener.getsockname()
        settings = Settings(_env_file=None, host=host, port=port)
        app = create_app(settings)
        config = uvicorn.Config(
            app,
            host=settings.host,
            port=settings.port,
            access_log=False,
            server_header=False,
            proxy_headers=False,
            ws="none",
            http="h11",
            lifespan="on",
            timeout_graceful_shutdown=3,
        )
        server = uvicorn.Server(config)
        controller = asyncio.create_task(control(server, app, settings.port))
        controller.add_done_callback(lambda _: setattr(server, "should_exit", True))
        try:
            await server.serve(sockets=[listener])
        finally:
            controller.cancel()


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--admin-helper":
        from local_ai_bridge.mcp_server.admin_helper import main as helper_main

        raise SystemExit(helper_main(sys.argv[2:]))
    if len(sys.argv) >= 2 and sys.argv[1] == "--admin-helper-task":
        from local_ai_bridge.mcp_server.admin_helper import main as helper_main

        raise SystemExit(helper_main(["--task", *sys.argv[2:]]))
    if len(sys.argv) >= 2 and sys.argv[1] == "--install-admin-task":
        from local_ai_bridge.mcp_server.admin_helper import main as helper_main

        raise SystemExit(helper_main(sys.argv[1:]))
    asyncio.run(run(int(sys.argv[1])))

import asyncio
import math
import secrets
from collections import deque
from time import monotonic

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .activity_log import MAX_STR_LEN, UNTRUSTED_STR_LEN, client_ip_from_scope, describe_auth_header

MAX_BODY = 512 * 1024
DISABLED_MCP_PATHS = ("/mcp", "/v1/mcp")
QUIET_READ_PATHS = {
    "/health",
    "/api/v1/status",
    "/api/v1/logs",
    "/api/v1/logs/settings",
    "/api/v1/audit",
    "/api/v1/mcp/approvals",
    "/api/v1/mcp/grants",
    "/api/v1/mcp/clients",
    "/api/v1/workspaces",
    "/api/v1/feedback",
}


class LocalGuard:
    def __init__(self, app: ASGIApp, limit: int):
        self.app = app
        self.limit = limit
        # Counted apart, so requests without the admin token cannot use up the owner's share.
        self.recent_authorized: deque[float] = deque()
        self.recent_unauthorized: deque[float] = deque()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        activity_log = getattr(scope["app"].state, "activity_log", None)
        method = scope.get("method", "WS")
        path = scope.get("path", "")
        ip = client_ip_from_scope(scope)
        headers = Headers(scope=scope)
        auth = headers.getlist("authorization")
        scheme, _, value = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
        if scheme.lower() != "bearer":
            value = ""
        authorized = secrets.compare_digest(value.encode("latin1"), scope["app"].state.admin_token)

        def log_event(
            *,
            level: str,
            category: str,
            event: str,
            outcome: str,
            message: str,
            actor: str | None = None,
            details: dict | None = None,
        ) -> None:
            if activity_log is not None:
                activity_log.write(
                    level=level,
                    category=category,
                    event=event,
                    outcome=outcome,
                    actor=actor,
                    message=message,
                    surface="management",
                    target=path,
                    details={"method": method, "path": path, "client_ip": ip, **(details or {})},
                    text_limit=MAX_STR_LEN if authorized else UNTRUSTED_STR_LEN,
                )

        async def no_cache(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers["Cache-Control"] = "no-store"
                # Some Windows security software relabels fixed-length /mcp replies as chunked
                # without chunking the body. Letting the server chunk them keeps them valid.
                if path in DISABLED_MCP_PATHS:
                    del response_headers["content-length"]
            await send(message)

        async def reject(code: int, detail: str, **headers: str) -> None:
            response = JSONResponse({"detail": detail}, status_code=code, headers=headers)
            await response(scope, receive, no_cache)

        now = monotonic()
        recent = self.recent_authorized if authorized else self.recent_unauthorized
        while recent and recent[0] <= now - 60:
            recent.popleft()
        if len(recent) >= self.limit:
            log_event(
                level="warning",
                category="security",
                event="management.rate_limited",
                outcome="rejected",
                message=f"Rate limit exceeded on {method} {path}",
                details={"status": 429, "limit": self.limit},
            )
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            retry = str(math.ceil(recent[0] + 60 - now))
            return await reject(429, "Too many requests", **{"Retry-After": retry})
        recent.append(now)
        if scope["type"] == "websocket":
            log_event(
                level="warning",
                category="security",
                event="management.websocket_rejected",
                outcome="rejected",
                message=f"Rejected WebSocket upgrade on management {path}",
                details={"status": 403},
            )
            await send({"type": "websocket.close", "code": 1008})
            return

        if "origin" in headers:
            log_event(
                level="warning",
                category="security",
                event="management.origin_rejected",
                outcome="rejected",
                message=f"Blocked browser Origin on management {method} {path}",
                details={"status": 403, "origin": headers.get("origin")},
            )
            return await reject(403, "Browser origins are disabled")
        if path != "/health":
            if path in DISABLED_MCP_PATHS:
                log_event(
                    level="warning",
                    category="security",
                    event="management.local_mcp_blocked",
                    outcome="rejected",
                    message=f"Blocked disabled local MCP route {method} {path}",
                    details={"status": 404, "auth": describe_auth_header(headers)},
                )
                return await reject(404, "Local MCP endpoint is disabled")
            if not authorized:
                log_event(
                    level="warning",
                    category="auth",
                    event="management.unauthorized",
                    outcome="rejected",
                    message=f"Unauthorized management request {method} {path}",
                    details={
                        "status": 401,
                        "auth": describe_auth_header(headers),
                        "user_agent": headers.get("user-agent"),
                    },
                )
                return await reject(401, "Unauthorized", **{"WWW-Authenticate": "Bearer"})

        length = headers.get("content-length", "0")
        if not length.isascii() or not length.isdecimal() or len(length) > 10:
            log_event(
                level="warning",
                category="security",
                event="management.invalid_length",
                outcome="rejected",
                message=f"Invalid Content-Length on {method} {path}",
                details={"status": 400},
            )
            return await reject(400, "Invalid content length")
        if int(length) > MAX_BODY:
            log_event(
                level="warning",
                category="security",
                event="management.payload_too_large",
                outcome="rejected",
                message=f"Oversized body ({length} bytes) on {method} {path}",
                details={"status": 413, "content_length": int(length)},
            )
            return await reject(413, "Request too large")

        body = bytearray()
        try:
            async with asyncio.timeout(10):
                async for chunk in Request(scope, receive).stream():
                    if len(body) + len(chunk) > MAX_BODY:
                        log_event(
                            level="warning",
                            category="security",
                            event="management.payload_too_large",
                            outcome="rejected",
                            message=f"Oversized streamed body on {method} {path}",
                            details={"status": 413},
                        )
                        return await reject(413, "Request too large")
                    body.extend(chunk)
        except ClientDisconnect:
            return
        except TimeoutError:
            log_event(
                level="warning",
                category="admin",
                event="management.timeout",
                outcome="failed",
                message=f"Request body timed out on {method} {path}",
                details={"status": 408},
            )
            return await reject(408, "Request timed out")

        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        status_holder: dict[str, int] = {}

        async def tracked_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["code"] = message["status"]
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, replay, tracked_send)
        status = status_holder.get("code", 0)
        is_quiet_ok = method == "GET" and path in QUIET_READ_PATHS and 200 <= status < 300
        if not is_quiet_ok and not (
            method == "DELETE" and path == "/api/v1/logs" and status == 200
        ):
            log_event(
                level="warning" if status >= 400 else "info",
                category="admin",
                event="management.http",
                outcome="ok" if status < 400 else "failed",
                message=f"{method} {path} -> HTTP {status}",
                actor="admin",
                details={"status": status},
            )

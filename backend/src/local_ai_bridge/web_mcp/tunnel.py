"""Explicit, stable tunnel forwarding to the isolated OAuth and MCP listener."""

import asyncio
import json
import re
import socket
import time
from collections import deque
from contextlib import suppress

import ngrok
import uvicorn
from fastapi import HTTPException
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse

from ..activity_log import UNTRUSTED_STR_LEN, client_ip_from_scope, describe_auth_header
from ..database import connect
from ..mcp_server.management import audit
from ..remote import Listener
from .clients import endpoint, endpoint_token, local_token
from .oauth import Issuer
from .probe import ProbeNetwork, verify

LOCALHOST = "127.0.0.1"
START_SECONDS = 55  # Covers the listener, ngrok and every self-check attempt.


class Public:
    """No routes inherited from the management application, even for malformed URLs."""

    def __init__(
        self,
        origin,
        service,
        base_path="",
        external=False,
        rate_limit=0,
        redirect_uris=(),
    ):
        self.oauth = Issuer(origin, service, base_path, extra_callbacks=redirect_uris)
        self.external = external
        self.rate_limit = rate_limit
        self.recent_authorized: deque[float] = deque()
        self.recent_unauthorized: deque[float] = deque()

    def _log(
        self,
        *,
        level="info",
        category="tunnel",
        event: str,
        outcome: str,
        message: str,
        actor: str | None = None,
        details: dict | None = None,
    ) -> None:
        self.oauth.service.activity_log.write(
            level=level,
            category=category,
            event=event,
            outcome=outcome,
            actor=actor,
            surface="web_mcp",
            message=message,
            details=details,
            text_limit=UNTRUSTED_STR_LEN,
        )

    async def __call__(self, scope, receive, send):
        headers = Headers(scope=scope)
        path = scope["path"]
        method = scope.get("method", "")
        ip = client_ip_from_scope(scope)
        fwd_for = headers.get("x-forwarded-for")
        user_agent = headers.get("user-agent")
        auth = self.oauth
        mcp_path = f"{auth.base_path}/mcp"
        base_details = {
            "method": method,
            "path": path,
            "client_ip": ip,
            "forwarded_for": fwd_for,
            "user_agent": user_agent,
            "host": headers.get("host"),
        }

        async def secure(message):
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h["Cache-Control"] = "no-store"
                # Preserve Origin for our consent form. Do not send URLs to third parties.
                h["Referrer-Policy"] = "same-origin"
                h["X-Content-Type-Options"] = "nosniff"
                h["X-Frame-Options"] = "DENY"
                h["Content-Security-Policy"] = (
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                    "base-uri 'none'; form-action 'self'"
                )
                # Use ASGI framing for both MCP and resource discovery on Windows.
                if path.endswith("/mcp") and "content-length" in h:
                    del h["content-length"]
            await send(message)

        async def reject(code, **extra):
            await JSONResponse({"status": code}, status_code=code, headers=extra)(
                scope, receive, secure
            )

        if (
            not auth.enabled
            or headers.getlist("host") != [auth.origin[8:]]
            or headers.getlist("x-forwarded-proto") != ["https"]
        ):
            self._log(
                level="warning",
                category="security",
                event="tunnel.host_or_proto_rejected",
                outcome="rejected",
                message=f"Rejected {method} {path} (enabled/host/proto check)",
                details={
                    **base_details,
                    "status": 403,
                    "enabled": auth.enabled,
                    "forwarded_proto": headers.get("x-forwarded-proto"),
                },
            )
            return await reject(403)
        token = None
        token_value = ""
        if path == mcp_path:
            values = headers.getlist("authorization")
            if "origin" in headers:
                self._log(
                    level="warning",
                    category="security",
                    event="tunnel.origin_rejected",
                    outcome="rejected",
                    message=f"Blocked Origin header on {method} {path}",
                    details={**base_details, "status": 403, "origin": headers.get("origin")},
                )
                return await reject(403)
            kind, _, token_value = values[0].partition(" ") if len(values) == 1 else ("", "", "")
            token = await auth.load_access_token(token_value) if kind.lower() == "bearer" else None
        is_probe_request = (
            auth.is_probe_token(token_value)
            if path == mcp_path
            else (
                auth.probe is not None
                and method == "GET"
                and path
                in (
                    auth.resource_metadata_path,
                    auth.resource_metadata_fallback_path,
                    auth.issuer_metadata_path,
                )
            )
        )
        if self.rate_limit > 0 and not is_probe_request:
            now = time.monotonic()
            recent = self.recent_authorized if token else self.recent_unauthorized
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= self.rate_limit:
                self._log(
                    level="warning",
                    category="security",
                    event="tunnel.rate_limited",
                    outcome="rejected",
                    message=f"Rate limit exceeded ({self.rate_limit}/min) on {method} {path}",
                    details={**base_details, "status": 429, "limit": self.rate_limit},
                )
                return await reject(429, **{"Retry-After": "60"})
            recent.append(now)
        if path == mcp_path:
            if not token:
                auth_desc = describe_auth_header(headers)
                reason = (
                    "missing_token"
                    if not values
                    else "bad_scheme_or_duplicate"
                    if kind.lower() != "bearer"
                    else "invalid_or_expired_token"
                )
                self._log(
                    level="info" if auth.probe is not None and not values else "warning",
                    category="auth",
                    event="tunnel.unauthorized",
                    outcome="rejected",
                    message=f"Unauthorized MCP request {method} {path} ({reason})",
                    details={
                        **base_details,
                        "status": 401,
                        "reason": reason,
                        "auth": auth_desc,
                        "probe_active": auth.probe is not None,
                    },
                )
                meta = auth.resource_metadata_url
                return await reject(
                    401, **{"WWW-Authenticate": f'Bearer resource_metadata="{meta}"'}
                )
            if method not in ("POST", "DELETE") or (
                method == "DELETE" and "mcp-session-id" not in headers
            ):
                self._log(
                    level="warning",
                    category="security",
                    event="tunnel.method_not_allowed",
                    outcome="rejected",
                    actor="mcp:" + token.subject,
                    message=f"Disallowed method {method} on {path}",
                    details={**base_details, "status": 405},
                )
                return await reject(405, Allow="POST, DELETE")
            # Only the validated identity and MCP headers reach the SDK, never bearer values.
            state = scope.setdefault("state", {})
            state["mcp_client_id"] = token.subject
            state["mcp_surface"] = "web_mcp"
            forwarded = MutableHeaders(scope=scope)
            del forwarded["authorization"]
            forwarded["host"] = LOCALHOST
        elif method == "POST" and path in (
            f"{auth.base_path}/token",
            f"{auth.base_path}/consent",
            f"{auth.base_path}/revoke",
        ):
            if (
                headers.get("content-type", "").split(";")[0].strip()
                != "application/x-www-form-urlencoded"
            ):
                self._log(
                    level="warning",
                    category="security",
                    event="tunnel.invalid_content_type",
                    outcome="rejected",
                    message=f"Rejected content-type on {method} {path}",
                    details={
                        **base_details,
                        "status": 415,
                        "content_type": headers.get("content-type"),
                    },
                )
                return await reject(415)
        elif method != "GET" or path not in (
            f"{auth.base_path}/authorize",
            auth.resource_metadata_fallback_path,
            auth.resource_metadata_path,
            auth.issuer_metadata_path,
        ):
            self._log(
                level="warning",
                category="security",
                event="tunnel.not_found",
                outcome="rejected",
                message=f"Rejected unknown public route {method} {path}",
                details={**base_details, "status": 404},
            )
            return await reject(404)

        buf = bytearray()
        try:
            async with asyncio.timeout(10):
                async for chunk in Request(scope, receive).stream():
                    if len(buf) + len(chunk) > (512 * 1024 if path == mcp_path else 16384):
                        self._log(
                            level="warning",
                            category="security",
                            event="tunnel.payload_too_large",
                            outcome="rejected",
                            message=f"Rejected oversized payload on {method} {path}",
                            details={**base_details, "status": 413},
                        )
                        return await reject(413)
                    buf.extend(chunk)
        except TimeoutError:
            self._log(
                level="warning",
                category="tunnel",
                event="tunnel.body_timeout",
                outcome="failed",
                message=f"Body read timed out on {method} {path}",
                details={**base_details, "status": 408},
            )
            return await reject(408)
        except ClientDisconnect:
            self._log(
                level="warning",
                category="tunnel",
                event="tunnel.client_disconnect",
                outcome="failed",
                message=f"Client disconnected on {method} {path}",
                details=base_details,
            )
            return
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(buf), "more_body": False}

        if not auth.enabled:
            self._log(
                level="warning",
                category="security",
                event="tunnel.disabled_mid_request",
                outcome="rejected",
                message=f"Tunnel disabled before handling {method} {path}",
                details={**base_details, "status": 403},
            )
            return await reject(403)
        if path == mcp_path:
            if not await auth.load_access_token(token_value):
                self._log(
                    level="warning",
                    category="auth",
                    event="tunnel.token_revoked",
                    outcome="rejected",
                    message=f"Token invalidated before executing {method} {path}",
                    details={**base_details, "status": 401},
                )
                return await reject(401)
            if auth.base_path:
                scope["path"] = "/mcp"
                if "raw_path" in scope:
                    scope["raw_path"] = b"/mcp"
            await auth.service(scope, replay, secure)
        else:
            await auth.routes(scope, replay, secure)


async def launch(domain, token, port):
    session = await ngrok.SessionBuilder().authtoken(token).connect()
    try:
        builder = session.http_endpoint().scheme("https").domain(domain).pooling_enabled(False)
        listener = await builder.listen_and_forward(f"http://{LOCALHOST}:{port}")
        if listener.url() != "https://" + domain:
            raise HTTPException(503, "ngrok returned a different domain. Sharing was cancelled.")
        return session, listener
    except BaseException:
        await session.close()
        raise


class Tunnel:
    def __init__(self, service):
        self.service = service
        self.probe_network = ProbeNetwork()
        self.lock = asyncio.Lock()
        self.public = None
        self.session = None
        self.forwarder = None
        self.server = None
        self.listener = None
        self.task = None
        self.monitor = None
        self.ready = False
        self.local_available = bool(local_token())

    def _snapshot(self) -> tuple[bool, str | None]:
        public = self.public
        ready = self.ready
        monitor = self.monitor
        task = self.task
        running = bool(
            public
            and public.oauth.enabled
            and ready
            and (monitor is None or not monitor.done())
            and task
            and not task.done()
        )
        return running, public.oauth.resource if running else None

    @property
    def running(self):
        return self._snapshot()[0]

    def status(self):
        running, url = self._snapshot()
        with connect(self.service.database) as db:
            row = endpoint(db)
            domain = row["domain"] if row else None
            stored = bool(row and row["protected_token"])
            linked = [
                r[0]
                for r in db.execute(
                    "SELECT mcp_id FROM web_sessions WHERE refresh_until>? ORDER BY mcp_id",
                    (time.time(),),
                )
            ]
        provider = row["provider"] if row else "external"
        return {
            "available": bool(
                domain and (provider == "external" or stored or self.local_available)
            ),
            "provider": provider,
            "port": row["port"] if row else 8788,
            "domain": domain,
            "base_path": row["base_path"] if row else "",
            "rate_limit": row["rate_limit"] if row else 0,
            "redirect_uris": json.loads(row["redirect_uris"]) if row else [],
            "token_source": (
                None
                if provider == "external"
                else "saved"
                if stored
                else "local"
                if self.local_available
                else None
            ),
            "running": running,
            "url": url,
            "linked": linked,
        }

    def forget(self, cid):
        public = self.public
        if public:
            public.oauth.forget(cid)

    async def start(self):
        async with self.lock:
            if self.running:
                return
            await self._close()
            with connect(self.service.database) as db:
                row = endpoint(db)
                if not row:
                    raise HTTPException(409, "Configure a public domain first")
                external = row["provider"] == "external"
                token = None if external else endpoint_token(row)
                if not external and not token:
                    raise HTTPException(409, "Set up your ngrok domain and authtoken first")
                domain = row["domain"]
                base_path = row["base_path"]
                rate_limit = row["rate_limit"]
                redirect_uris = json.loads(row["redirect_uris"])
                if not db.execute("""SELECT 1 FROM web_clients w JOIN mcp_clients m
                        ON w.mcp_id=m.id WHERE m.revoked_at IS NULL""").fetchone():
                    raise HTTPException(409, "Add an AI web connection first")
            try:
                async with asyncio.timeout(START_SECONDS):
                    self.listener = socket.socket()
                    self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    try:
                        self.listener.bind((LOCALHOST, row["port"] if external else 0))
                    except OSError:
                        self.service.activity_log.write(
                            level="error",
                            category="tunnel",
                            event="web_mcp.start_failed",
                            outcome="failed",
                            actor="admin",
                            surface="web_mcp",
                            message=f"Cannot bind dedicated MCP port {row['port']}",
                            details={"external": external, "port": row["port"]},
                        )
                        raise HTTPException(
                            409, "Cannot bind the dedicated MCP port. Choose another free port."
                        ) from None
                    self.public = Public(
                        "https://" + domain,
                        self.service,
                        base_path,
                        external=external,
                        rate_limit=rate_limit,
                        redirect_uris=redirect_uris,
                    )
                    self.server = Listener(
                        uvicorn.Config(
                            self.public,
                            ws="none",
                            http="h11",
                            access_log=False,
                            server_header=False,
                            proxy_headers=False,
                            lifespan="off",
                            limit_concurrency=24,
                            timeout_graceful_shutdown=3,
                        )
                    )
                    self.task = asyncio.create_task(self.server.serve(sockets=[self.listener]))
                    while not self.server.started:
                        if self.task.done():
                            raise OSError
                        await asyncio.sleep(0.03)
                    if not external:
                        try:
                            self.session, self.forwarder = await launch(
                                domain, token, self.listener.getsockname()[1]
                            )
                        except HTTPException as exc:
                            self.service.activity_log.write(
                                level="error",
                                category="tunnel",
                                event="web_mcp.start_failed",
                                outcome="failed",
                                actor="admin",
                                surface="web_mcp",
                                message=str(exc.detail),
                                details={"external": False, "domain": domain},
                            )
                            raise
                    await verify(self.public, self.probe_network)
                    if self.forwarder:
                        self.monitor = asyncio.create_task(self._watch(self.forwarder))
                    await asyncio.to_thread(self.service.bump_epoch, "web_mcp")
                    self.ready = True
                    with connect(self.service.database) as db:
                        audit(db, "web_mcp.start", None)
                    self.service.activity_log.write(
                        category="tunnel",
                        event="web_mcp.start",
                        outcome="ok",
                        actor="admin",
                        surface="web_mcp",
                        target=self.public.oauth.resource,
                        message=f"Sharing started at {self.public.oauth.resource}",
                        details={
                            "provider": "external" if external else "ngrok",
                            "port": self.listener.getsockname()[1],
                            "base_path": base_path,
                            "rate_limit": rate_limit,
                        },
                    )
            except asyncio.CancelledError, HTTPException:
                await self._close()
                raise
            except Exception as exc:
                await self._close()
                self.service.activity_log.write(
                    level="error",
                    category="tunnel",
                    event="web_mcp.start_failed",
                    outcome="failed",
                    actor="admin",
                    surface="web_mcp",
                    message=f"Tunnel startup failed ({type(exc).__name__})",
                    details={"external": external, "error_type": type(exc).__name__},
                )
                if external:
                    raise HTTPException(
                        503, "Check that your proxy forwards HTTPS to the dedicated local port."
                    ) from None
                error = re.search(r"ERR_NGROK_[0-9]+", str(exc))
                code = error.group() + " \u00b7 " if error else ""
                raise HTTPException(
                    503,
                    code + "Cannot start ngrok. Check the assigned domain, token and network. "
                    "Close other tunnels on this domain.",
                ) from None

    async def _watch(self, forwarder):
        with suppress(Exception):
            await forwarder.join()
        async with self.lock:
            if self.forwarder is forwarder:
                self.service.activity_log.write(
                    level="warning",
                    category="tunnel",
                    event="web_mcp.disconnected",
                    outcome="failed",
                    surface="web_mcp",
                    message="Embedded ngrok tunnel disconnected; sharing stopped",
                )
                await self._close()

    def _reset_service_sessions(self, public: Public) -> None:
        self.service.bump_epoch("web_mcp")
        linked = public.oauth.linked()
        with self.service.lock:
            for cid in linked:
                self.service.approvals.cancel(client_id=cid)

    async def _close(self):
        self.ready = False
        if self.public:
            self.public.oauth.enabled = False
        if self.monitor and self.monitor is not asyncio.current_task():
            self.monitor.cancel()
        for handle in (self.forwarder, self.session):
            if handle:
                with suppress(Exception):
                    await asyncio.wait_for(handle.close(), 3)
        if self.server:
            self.server.should_exit = True
        if self.task:
            await self.task
        if self.listener:
            self.listener.close()
        if self.public:
            await asyncio.to_thread(self._reset_service_sessions, self.public)
        self.public = self.server = self.session = self.forwarder = None
        self.listener = self.task = self.monitor = None

    async def stop(self):
        async with self.lock:
            if self.public:
                await self._close()
                with connect(self.service.database) as db:
                    audit(db, "web_mcp.stop", None)
                self.service.activity_log.write(
                    category="tunnel",
                    event="web_mcp.stop",
                    outcome="ok",
                    actor="admin",
                    surface="web_mcp",
                    message="Sharing stopped",
                )

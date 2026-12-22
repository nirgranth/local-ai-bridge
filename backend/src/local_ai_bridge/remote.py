"""Optional TLS-only OAuth resource server. Shares the local approval queue, never its router."""

import asyncio
import socket
import time
from collections import deque
from contextlib import asynccontextmanager, nullcontext
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response

from .activity_log import UNTRUSTED_STR_LEN, client_ip_from_scope, describe_auth_header
from .database import connect

METADATA = "/.well-known/oauth-protected-resource/mcp"


class Binding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1)
    client_id: str = Field(min_length=1)
    mcp_client_id: UUID


class RemoteSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resource: HttpUrl
    issuer: str
    signing_public_key: Path
    tls_certificate: Path
    tls_private_key: Path
    listen: IPv4Address = IPv4Address("127.0.0.1")
    port: int = Field(default=9443, ge=1, le=65535)
    rate_limit: int = Field(default=0, ge=0, le=10000)
    bindings: list[Binding] = Field(min_length=1)

    @model_validator(mode="after")
    def check(self):
        resource = self.resource
        issuer = HttpUrl(self.issuer)
        for url in (resource, issuer):
            if url.scheme != "https" or url.username or url.password or url.fragment or url.query:
                raise ValueError("Invalid OAuth URL")
        if resource.path != "/mcp" or self.listen.is_unspecified or self.listen.is_multicast:
            raise ValueError("Use an explicit address and /mcp")
        paths = [self.signing_public_key, self.tls_certificate, self.tls_private_key]
        if any(not p.is_absolute() or not p.is_file() for p in paths):
            raise ValueError("Use existing absolute paths")
        if len({(b.subject, b.client_id) for b in self.bindings}) != len(self.bindings):
            raise ValueError("Ambiguous client mapping")
        if len({b.mcp_client_id for b in self.bindings}) != len(self.bindings):
            raise ValueError("Each remote identity needs its own MCP grant")
        return self

    @property
    def authority(self):
        return str(self.resource).split("/")[2]


class Resource:
    def __init__(self, config, service):
        self.config = config
        self.service = service
        self.key = load_pem_public_key(config.signing_public_key.read_bytes())
        if not isinstance(self.key, RSAPublicKey) or self.key.key_size < 2048:
            raise ValueError("Expected an RSA verification key with at least 2048 bits")
        self.recent_authorized: deque[float] = deque()
        self.recent_unauthorized: deque[float] = deque()

    def _log(self, *, level="info", category="auth", event, outcome, message, details=None):
        self.service.activity_log.write(
            level=level,
            category=category,
            event=event,
            outcome=outcome,
            surface="remote",
            message=message,
            details=details,
            text_limit=UNTRUSTED_STR_LEN,
        )

    def _authenticate_claims(self, headers):
        values = headers.getlist("authorization")
        if len(values) != 1:
            return None, "missing_or_duplicate_auth", None
        kind, _, token = values[0].partition(" ")
        if kind.lower() != "bearer" or len(token) > 8192 or not token:
            return None, "bad_auth_scheme", None
        try:
            if jwt.get_unverified_header(token).get("typ") not in ("at+jwt", "application/at+jwt"):
                return None, "invalid_jwt_typ", None
            claims = jwt.decode(
                token,
                self.key,
                algorithms=["RS256"],
                issuer=self.config.issuer,
                audience=str(self.config.resource),
                options={
                    "strict_aud": True,
                    "require": ["iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope"],
                },
            )
            if "mcp:tools" not in claims["scope"].split() or claims["exp"] - claims["iat"] > 3600:
                return None, "invalid_scope_or_ttl", None
        except jwt.ExpiredSignatureError:
            return None, "jwt_expired", None
        except jwt.InvalidTokenError, ValueError, TypeError, AttributeError, OverflowError:
            return None, "jwt_invalid", None
        for binding in self.config.bindings:
            if (binding.subject, binding.client_id) == (claims["sub"], claims["client_id"]):
                cid = str(binding.mcp_client_id)
                with connect(self.service.database) as db:
                    if db.execute(
                        """SELECT 1 FROM mcp_clients
                        WHERE id=? AND revoked_at IS NULL
                        AND subject LIKE 'remote:%'""",
                        (cid,),
                    ).fetchone():
                        return cid, "ok", claims
                return None, "client_revoked", None
        return None, "unbound_identity", None

    def authenticate(self, headers, ip: str | None = None):
        cid, reason, _ = self._authenticate_claims(headers)
        return cid, reason

    async def __call__(self, scope, receive, send):
        headers = Headers(scope=scope)
        path = scope.get("path", "")
        method = scope.get("method", "")
        ip = client_ip_from_scope(scope)

        async def no_cache(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        async def reply(code, **extra):
            await Response(status_code=code, headers=extra)(scope, receive, no_cache)

        if (
            scope["scheme"] != "https"
            or headers.getlist("host") != [self.config.authority]
            or "origin" in headers
        ):
            self._log(
                level="warning",
                category="security",
                event="remote.origin_or_host_rejected",
                outcome="rejected",
                message=f"Rejected remote {method} {path} (scheme/host/origin)",
                details={
                    "client_ip": ip,
                    "scheme": scope.get("scheme"),
                    "host": headers.get("host"),
                    "origin": headers.get("origin"),
                    "status": 403,
                },
            )
            return await reply(403)
        cid, reason, claims = (
            self._authenticate_claims(headers) if path == "/mcp" else (None, None, None)
        )
        if self.config.rate_limit > 0:
            now = time.monotonic()
            recent = self.recent_authorized if cid else self.recent_unauthorized
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= self.config.rate_limit:
                self._log(
                    level="warning",
                    category="security",
                    event="remote.rate_limited",
                    outcome="rejected",
                    message=f"Rate limit exceeded on remote {method} {path}",
                    details={"client_ip": ip, "status": 429, "limit": self.config.rate_limit},
                )
                return await reply(429, **{"Retry-After": "60"})
            recent.append(now)
        if path in (METADATA, METADATA.removesuffix("/mcp")) and method == "GET":
            self._log(
                category="oauth",
                event="remote.resource_metadata",
                outcome="ok",
                message=f"Served remote resource metadata {path}",
                details={"client_ip": ip, "path": path, "status": 200},
            )
            metadata = {
                "resource": str(self.config.resource),
                "authorization_servers": [self.config.issuer],
                "scopes_supported": ["mcp:tools"],
                "bearer_methods_supported": ["header"],
            }
            return await JSONResponse(metadata)(scope, receive, no_cache)
        if path != "/mcp":
            self._log(
                level="warning",
                category="security",
                event="remote.not_found",
                outcome="rejected",
                message=f"Rejected unknown remote path {method} {path}",
                details={"client_ip": ip, "path": path, "method": method, "status": 404},
            )
            return await reply(404)
        if not cid:
            self._log(
                level="warning",
                category="auth",
                event="remote.unauthorized",
                outcome="rejected",
                message=f"Rejected remote MCP auth ({reason})",
                details={
                    "client_ip": ip,
                    "reason": reason,
                    "auth": describe_auth_header(headers),
                    "status": 401,
                },
            )
            url = f"https://{self.config.authority}{METADATA}"
            return await reply(401, **{"WWW-Authenticate": f'Bearer resource_metadata="{url}"'})
        if method not in ("POST", "DELETE") or (
            method == "DELETE" and "mcp-session-id" not in headers
        ):
            self._log(
                level="warning",
                category="security",
                event="remote.method_not_allowed",
                outcome="rejected",
                message=f"Disallowed remote MCP method {method}",
                details={"client_ip": ip, "client_id": cid, "status": 405},
            )
            return await reply(405, Allow="POST, DELETE")
        state = scope.setdefault("state", {})
        state["mcp_client_id"] = cid
        state["mcp_surface"] = "remote"
        if claims:
            state["mcp_session_hint"] = f"jti:{claims['jti']}"
            state["mcp_session_exp"] = int(claims["exp"])
        del MutableHeaders(scope=scope)["authorization"]
        try:
            data = bytearray()
            async with asyncio.timeout(10):
                async for part in Request(scope, receive).stream():
                    if len(data) + len(part) > 512 * 1024:
                        self._log(
                            level="warning",
                            category="security",
                            event="remote.payload_too_large",
                            outcome="rejected",
                            message="Oversized remote MCP payload",
                            details={"client_ip": ip, "client_id": cid, "status": 413},
                        )
                        return await reply(413)
                    data.extend(part)
        except TimeoutError:
            self._log(
                level="warning",
                category="mcp",
                event="remote.body_timeout",
                outcome="failed",
                message="Remote MCP body timed out",
                details={"client_ip": ip, "client_id": cid, "status": 408},
            )
            return await reply(408)
        except ClientDisconnect:
            return
        sent = False

        async def body():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(data), "more_body": False}

        await self.service(scope, body, no_cache)


class Listener(uvicorn.Server):
    def capture_signals(self):
        # The main process owns CTRL+C and shuts down both listeners.
        return nullcontext()


@asynccontextmanager
async def serve_mcp(service, config_path):
    if not config_path:
        async with service.run():
            yield frozenset()
        return
    try:
        config = RemoteSettings.model_validate_json(config_path.read_bytes())
        resource = Resource(config, service)
    except OSError, ValueError, TypeError:
        raise RuntimeError("Invalid MCP TLS configuration or signing key") from None
    async with service.run((config.authority,)):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind((str(config.listen), config.port))
            server = Listener(
                uvicorn.Config(
                    resource,
                    ssl_certfile=str(config.tls_certificate),
                    ssl_keyfile=str(config.tls_private_key),
                    access_log=False,
                    lifespan="off",
                    server_header=False,
                    proxy_headers=False,
                    http="h11",
                    ws="none",
                    limit_concurrency=24,
                    timeout_graceful_shutdown=5,
                )
            )
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                while not server.started:
                    if task.done():
                        await task
                        raise RuntimeError("MCP HTTPS listener failed")
                    await asyncio.sleep(0.03)
                yield frozenset(str(b.mcp_client_id) for b in config.bindings)
            finally:
                server.should_exit = True
                await task

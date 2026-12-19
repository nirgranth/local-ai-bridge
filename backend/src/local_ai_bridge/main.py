import sqlite3
from contextlib import asynccontextmanager
from importlib.metadata import version

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .activity_log import BYTES_PER_MB, ActivityLog
from .api import health
from .config import Settings
from .database import connect, initialize
from .mcp_server import desktop
from .mcp_server.server import MCPService
from .middleware import LocalGuard
from .remote import serve_mcp
from .security import provision_token
from .web_mcp import clients as web_clients
from .web_mcp.tunnel import Tunnel


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    activity_log = ActivityLog(settings.log_file)
    mcp = MCPService(settings.database, activity_log=activity_log)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        app.state.activity_log = activity_log
        initialize(settings.database)
        log_max_mb = 0
        with connect(settings.database) as db:
            row = db.execute("SELECT value FROM app_settings WHERE key='log_max_mb'").fetchone()
            if row and str(row["value"]).isdecimal():
                log_max_mb = max(0, min(10240, int(row["value"])))
        activity_log.set_max_bytes(log_max_mb * BYTES_PER_MB)
        app.state.admin_token = provision_token(settings.token_file).encode("ascii")
        async with serve_mcp(mcp, settings.mcp_tls_config) as remote_clients:
            app.state.remote_clients = remote_clients
            app.state.web_mcp = Tunnel(mcp)
            activity_log.write(
                category="system",
                event="service.start",
                outcome="ok",
                message=f"Local AI Bridge started on {settings.host}:{settings.port}",
                details={
                    "version": app.version,
                    "host": settings.host,
                    "port": settings.port,
                    "remote_mcp_enabled": bool(remote_clients),
                    "log_file": str(settings.log_file),
                },
            )
            try:
                yield
            finally:
                await app.state.web_mcp.stop()
                desktop.stop_admin_helper()
                activity_log.write(
                    category="system",
                    event="service.stop",
                    outcome="ok",
                    message="Local AI Bridge stopped",
                )

    app = FastAPI(
        title="Local AI Bridge",
        version=version("local-ai-bridge"),
        lifespan=lifespan,
        openapi_url=None,
        redirect_slashes=False,
    )
    app.add_middleware(LocalGuard, limit=settings.requests_per_minute)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[settings.host, "localhost"])
    app.include_router(health.router)
    app.include_router(web_clients.router)
    mcp.install(app)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        activity_log.write(
            level="warning",
            category="admin",
            event="http.validation_error",
            outcome="rejected",
            message=f"{request.method} {request.url.path} failed validation",
            details={
                "method": request.method,
                "path": request.url.path,
                "errors": len(exc.errors()),
            },
        )
        return JSONResponse({"detail": "Invalid request. Check the API contract."}, 422)

    @app.exception_handler(sqlite3.Error)
    async def unavailable(request: Request, exc: sqlite3.Error):
        activity_log.write(
            level="error",
            category="system",
            event="database.error",
            outcome="failed",
            message=f"Database error handling {request.method} {request.url.path}",
            details={"error_type": type(exc).__name__},
        )
        return JSONResponse({"detail": "Database unavailable"}, 503)

    return app

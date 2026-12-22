import asyncio
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from ..activity_log import BYTES_PER_MB
from ..database import connect, transaction
from ..mcp_server import desktop
from ..mcp_server.management import audit

router = APIRouter()


class LogSettingsBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    max_mb: int = Field(ge=0, le=10240)


def _read_status_snapshot(service, database, data_dir) -> tuple[int, dict]:
    with service.lock:
        pending = len(service.approvals.pending())
    with connect(database) as db:
        uac = desktop.uac_status(db, data_dir)
    return pending, uac


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/api/v1/status")
async def status(request: Request) -> dict:
    state = request.app.state
    service = state.web_mcp.service
    pending, uac = await asyncio.to_thread(
        _read_status_snapshot, service, state.settings.database, state.settings.data_dir.resolve()
    )
    return {
        "pending_approvals": pending,
        "status": "ok",
        "version": request.app.version,
        "host": state.settings.host,
        "port": state.settings.port,
        "database": "ready",
        "remote_mcp": bool(state.remote_clients),
        "web_mcp": state.web_mcp.status(),
        "uac": uac,
        "services": {"management": "running", "mcp": "running"},
    }


@router.get("/api/v1/audit")
def events(request: Request):
    with connect(request.app.state.settings.database) as db:
        return [
            dict(r) for r in db.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 200")
        ]


@router.get("/api/v1/logs/settings")
def get_log_settings(request: Request):
    return request.app.state.activity_log.settings()


@router.put("/api/v1/logs/settings")
def update_log_settings(request: Request, body: LogSettingsBody):
    state = request.app.state
    with connect(state.settings.database) as db, transaction(db):
        db.execute(
            "INSERT OR REPLACE INTO app_settings(key, value) VALUES('log_max_mb', ?)",
            (str(body.max_mb),),
        )
        audit(db, "logs.settings", str(body.max_mb))
    updated = state.activity_log.set_max_bytes(body.max_mb * BYTES_PER_MB)
    label = "no limit" if body.max_mb == 0 else f"{body.max_mb} MB"
    state.activity_log.write(
        category="system",
        event="logs.settings",
        outcome="ok",
        actor="admin",
        target=str(body.max_mb),
        message=f"Updated activity log rollover limit to {label}",
        details={"max_mb": body.max_mb, "max_bytes": body.max_mb * BYTES_PER_MB},
    )
    return updated


@router.get("/api/v1/logs")
def read_logs(
    request: Request,
    limit: int = Query(default=300, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    category: str | None = Query(default=None, max_length=32),
    level: str | None = Query(default=None, max_length=16),
    outcome: str | None = Query(default=None, max_length=32),
    search: str | None = Query(default=None, max_length=200),
):
    return request.app.state.activity_log.read(
        limit=limit,
        offset=offset,
        category=category or None,
        level=level or None,
        outcome=outcome or None,
        search=search or None,
    )


@router.delete("/api/v1/logs")
def clear_logs(request: Request):
    cleared = request.app.state.activity_log.clear()
    with connect(request.app.state.settings.database) as db:
        audit(db, "logs.clear", str(request.app.state.settings.log_file))
    return cleared


@router.post("/api/v1/backup")
def backup(request: Request):
    settings = request.app.state.settings
    directory = settings.data_dir / "backups"
    directory.mkdir(exist_ok=True)
    path = directory / datetime.now(UTC).strftime("bridge-%Y%m%dT%H%M%S-%f.sqlite3")
    ok = False
    with connect(settings.database) as db:
        try:
            with connect(path) as dest:
                db.backup(dest)
                ok = dest.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        finally:
            if not ok:
                path.unlink(missing_ok=True)
        if not ok:
            raise HTTPException(503, "Backup verification failed")
        audit(db, "backup.create", path.name)
    request.app.state.activity_log.write(
        category="system",
        event="backup.create",
        outcome="ok",
        actor="admin",
        target=path.name,
        message=f"Created verified SQLite backup {path.name}",
    )
    return {"path": str(path)}

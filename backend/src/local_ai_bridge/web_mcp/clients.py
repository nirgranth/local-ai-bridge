import hashlib
import json
import os
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import pywintypes
import win32crypt
import yaml
from fastapi import APIRouter, HTTPException, Request
from pydantic import Field, SecretStr, model_validator

from ..database import connect, transaction
from ..mcp_server.management import NewClient, Strict, audit, create_identity

router = APIRouter(prefix="/api/v1/web-mcp")


DOMAIN = re.compile(
    r"(?:https://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"\.ngrok(?:-free)?\.(?:app|dev|io))(?:/mcp)?/?"
)


def _valid_redirect_uri(uri: str) -> str:
    parsed = urlsplit(uri)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not parsed.path
        or parsed.path == "/"
        or ".." in parsed.path.split("/")
    ):
        raise ValueError("Custom redirect URIs must be clean HTTPS callback URLs")
    return uri


class Endpoint(Strict):
    provider: Literal["ngrok", "external"] = "ngrok"
    port: int = Field(default=8788, ge=1024, le=65535)
    domain: str = Field(max_length=128)
    base_path: str = Field(default="", max_length=128)
    rate_limit: int = Field(default=0, ge=0, le=10000)
    redirect_uris: list[str] = Field(default_factory=list, max_length=16)
    authtoken: SecretStr | None = Field(default=None, min_length=16, max_length=512)
    use_local: bool = False

    @model_validator(mode="after")
    def hostname(self):
        hostname = (
            self.domain.lower().removeprefix("https://").removesuffix("/").removesuffix("/mcp")
        )
        if self.provider == "ngrok":
            if not DOMAIN.fullmatch(hostname) or "/" in hostname:
                raise ValueError("Enter the assigned ngrok domain")
        elif (
            self.authtoken
            or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", hostname)
            or hostname.endswith((".local", ".localhost", ".internal"))
        ):
            raise ValueError("Use a public HTTPS hostname")
        raw_path = self.base_path.strip().rstrip("/")
        if raw_path.endswith("/mcp"):
            raw_path = raw_path.removesuffix("/mcp").rstrip("/")
        if raw_path and not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        if raw_path:
            if self.provider != "external":
                raise ValueError("Subpaths are only supported with your own proxy")
            segments = raw_path[1:].split("/")
            if raw_path.startswith("/.well-known") or any(
                not re.fullmatch(r"[A-Za-z0-9._-]+", seg) or seg in (".", "..") for seg in segments
            ):
                raise ValueError("Use a clean subpath like /apps/8788")
        cleaned_redirects = []
        for raw_uri in self.redirect_uris:
            uri = raw_uri.strip()
            if uri:
                cleaned_redirects.append(_valid_redirect_uri(uri))
        self.domain = hostname
        self.base_path = raw_path
        self.redirect_uris = list(dict.fromkeys(cleaned_redirects))
        return self


def local_token():
    if token := os.getenv("NGROK_AUTHTOKEN"):
        return token
    for path in (
        Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "ngrok/ngrok.yml",
        Path.home() / ".ngrok2/ngrok.yml",
    ):
        try:
            if path.stat().st_size > 131072:
                continue
            config = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            if not isinstance(config, dict):
                continue
            agent = config.get("agent")
            token = (agent.get("authtoken") if isinstance(agent, dict) else None) or config.get(
                "authtoken"
            )
            if isinstance(token, str) and token:
                return token
        except OSError, ValueError, AttributeError, yaml.YAMLError, RecursionError:
            continue
    return None


def endpoint(db):
    return db.execute("SELECT * FROM web_endpoint WHERE singleton=1").fetchone()


def endpoint_token(row):
    if not row["protected_token"]:
        return local_token()
    return reveal({"mcp_id": "ngrok", "secret": row["protected_token"]})


@router.put("/settings")
async def configure(request: Request, body: Endpoint):
    hub = request.app.state.web_mcp
    if body.provider == "external" and body.port in (8787, request.app.state.settings.port):
        raise HTTPException(422, "Select a dedicated port, separate from the management API")
    async with hub.lock:
        if hub.running:
            raise HTTPException(409, "Stop sharing before editing the public domain")
        with connect(hub.service.database) as db, transaction(db):
            old = endpoint(db)
            protected = old["protected_token"] if old and not body.use_local else None
            if body.authtoken:
                value = body.authtoken.get_secret_value().strip()
                if not re.fullmatch(r"[A-Za-z0-9_-]{16,512}", value):
                    raise HTTPException(422, "Check the ngrok authtoken")
                protected = protect("ngrok", value)
            if body.provider == "external":
                protected = None
            elif not protected and not local_token():
                raise HTTPException(409, "Enter an ngrok authtoken or configure ngrok on this PC")
            if old and (old["domain"] != body.domain or old["base_path"] != body.base_path):
                db.execute("DELETE FROM web_sessions")
            db.execute(
                "INSERT OR REPLACE INTO web_endpoint"
                "(singleton,domain,protected_token,provider,port,base_path,rate_limit,redirect_uris)"
                " VALUES(1,?,?,?,?,?,?,?)",
                (
                    body.domain,
                    protected,
                    body.provider,
                    body.port,
                    body.base_path,
                    body.rate_limit,
                    json.dumps(body.redirect_uris),
                ),
            )
            audit(db, "web_mcp.endpoint", None)
    hub.service.activity_log.write(
        category="tunnel",
        event="web_mcp.endpoint",
        outcome="ok",
        actor="admin",
        surface="web_mcp",
        target=f"https://{body.domain}{body.base_path}/mcp",
        message=f"Saved tunnel settings for {body.domain}{body.base_path}",
        details={
            "provider": body.provider,
            "domain": body.domain,
            "base_path": body.base_path,
            "port": body.port,
            "rate_limit": body.rate_limit,
            "redirect_uris_count": len(body.redirect_uris),
            "authtoken_updated": bool(body.authtoken),
        },
    )
    hub.local_available = bool(local_token())
    return hub.status()


class Pair(Strict):
    client_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,95}$")
    client_secret: SecretStr | None = Field(default=None, min_length=32, max_length=256)

    @model_validator(mode="after")
    def validate(self):
        if self.model_fields_set & {"client_id", "client_secret"} and (
            not self.client_id or not self.client_secret
        ):
            raise ValueError("Supply both credentials or omit both for generation")
        if self.client_secret:
            value = self.client_secret.get_secret_value()
            if (
                not value.isascii()
                or not value.isprintable()
                or " " in value
                or value.startswith(("lab_api_", "lab_mcp_", "lab_admin_", "AIza"))
                or value == self.client_id
            ):
                raise ValueError("Use a dedicated OAuth secret")
        return self


class WebClient(NewClient, Pair):
    pass


def protect(cid, secret):
    try:
        return win32crypt.CryptProtectData(
            secret.encode(), "Local AI Bridge Connected Apps", cid.encode(), None, None, 1
        )
    except pywintypes.error:
        raise HTTPException(503, "Windows credential protection unavailable") from None


def reveal(row):
    try:
        return win32crypt.CryptUnprotectData(row["secret"], row["mcp_id"].encode(), None, None, 1)[
            1
        ].decode()
    except pywintypes.error, ValueError:
        raise HTTPException(
            503, "Could not open the client secret. Rotate it in Local AI Bridge."
        ) from None


def active(db, cid):
    return db.execute(
        """SELECT w.* FROM web_clients w JOIN mcp_clients c ON c.id=w.mcp_id
        WHERE c.revoked_at IS NULL AND w.mcp_id=?""",
        (cid,),
    ).fetchone()


def write_pair(db, cid, body):
    public_id = body.client_id or "ai-" + secrets.token_hex(12)
    secret = (
        body.client_secret.get_secret_value() if body.client_secret else secrets.token_urlsafe(36)
    )
    fingerprint = hashlib.sha256(secret.encode()).digest()
    try:
        db.execute(
            """INSERT INTO web_clients(mcp_id,client_id,secret,fingerprint)
            VALUES(?,?,?,?) ON CONFLICT(mcp_id) DO UPDATE SET client_id=excluded.client_id,
            secret=excluded.secret,fingerprint=excluded.fingerprint""",
            (cid, public_id, protect(cid, secret), fingerprint),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(
            409, "Choose a unique client ID and secret for this connection"
        ) from None
    return {"id": cid, "client_id": public_id, "client_secret": secret}


@router.post("/clients", status_code=201)
async def add(request: Request, body: WebClient):
    hub = request.app.state.web_mcp
    cid = str(uuid4())
    with hub.service.lock, connect(hub.service.database) as db, transaction(db):
        create_identity(db, cid, "web", body)
        pair = write_pair(db, cid, body)
        audit(db, "web_mcp.create", cid)
    hub.service.activity_log.write(
        category="admin",
        event="web_mcp.create",
        outcome="ok",
        actor="admin",
        surface="web_mcp",
        target=cid,
        message=f"Created AI web connector '{body.label}'",
        details={"label": body.label, "client_id": pair["client_id"]},
    )
    return pair


@router.post("/clients/{client_id}/rotate")
async def rotate(request: Request, client_id: UUID, body: Pair):
    hub = request.app.state.web_mcp
    cid = str(client_id)
    with hub.service.lock, connect(hub.service.database) as db, transaction(db):
        old = active(db, cid)
        if not old:
            raise HTTPException(404, "No active AI web connection")
        pair = write_pair(db, cid, body)
        if secrets.compare_digest(
            old["fingerprint"], hashlib.sha256(pair["client_secret"].encode()).digest()
        ):
            raise HTTPException(409, "Choose a new client secret")
        audit(db, "web_mcp.rotate", cid)
        db.execute("DELETE FROM web_sessions WHERE mcp_id=?", (cid,))
        hub.service.approvals.cancel(client_id=cid)
        hub.forget(cid)
    hub.service.activity_log.write(
        category="auth",
        event="web_mcp.rotate",
        outcome="ok",
        actor="admin",
        surface="web_mcp",
        target=cid,
        message=f"Rotated OAuth credentials for {cid}",
        details={"client_id": pair["client_id"]},
    )
    return pair


@router.post("/clients/{client_id}/setup")
async def setup(request: Request, client_id: UUID):
    hub = request.app.state.web_mcp
    cid = str(client_id)
    with connect(hub.service.database) as db:
        row = active(db, cid)
        if not row:
            raise HTTPException(404, "No active AI web connection")
        result = {"client_id": row["client_id"], "client_secret": reveal(row)}
        if hub.running:
            result["pairing_code"] = hub.public.oauth.pair(cid)
            result["url"] = hub.public.oauth.resource
        audit(db, "web_mcp.setup", cid)
    hub.service.activity_log.write(
        category="auth",
        event="web_mcp.setup",
        outcome="ok",
        actor="admin",
        surface="web_mcp",
        target=cid,
        message=f"Viewed setup details / issued pairing code for {row['client_id']}",
        details={"client_id": row["client_id"], "sharing_running": hub.running},
    )
    return result


@router.post("/start")
async def start(request: Request):
    hub = request.app.state.web_mcp
    await hub.start()
    return hub.status()


@router.post("/stop")
async def stop(request: Request):
    hub = request.app.state.web_mcp
    await hub.stop()
    return hub.status()

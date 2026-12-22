import json
import sqlite3
import time
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from threading import Lock
from uuid import uuid4

from anyio import to_thread
from fastapi import FastAPI
from mcp import types
from mcp.server import Server
from mcp.server.streamable_http import MCP_SESSION_ID_HEADER
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError
from starlette.datastructures import Headers
from starlette.responses import Response

from ..activity_log import ActivityLog, redact_text, summarize_browser_steps
from ..database import connect, transaction
from .approvals import Approvals
from .management import audit, create_feedback, management
from .permissions import fixed_drives
from .tools import TOOLS, UnlockedRead, definitions, execute

__all__ = ["MCPService"]


def grants(db, client_id):
    client = db.execute(
        """SELECT write_mode, command_mode, admin_mode, browser_mode,
        tier_workspaces, tier_user_files, tier_system,
        tier_ssh_secrets, tier_browser_data, tier_databases,
        normal_cli_tier, admin_cli_tier
        FROM mcp_clients WHERE id=? AND revoked_at IS NULL""",
        (client_id,),
    ).fetchone()
    if not client:
        return []
    client_info = dict(client)
    rows = [
        {**dict(row), **client_info, "full_pc": False}
        for row in db.execute(
            """SELECT w.* FROM mcp_grants g
            JOIN workspaces w ON w.id=g.workspace_id
            WHERE g.client_id=? ORDER BY w.root""",
            (client_id,),
        ).fetchall()
    ]
    full_pc_tiers = (
        client_info["tier_user_files"],
        client_info["tier_system"],
        client_info["tier_ssh_secrets"],
        client_info["tier_browser_data"],
        client_info["tier_databases"],
    )
    if any(level != "none" for level in full_pc_tiers):
        any_rw = any(level == "read_write" for level in full_pc_tiers)
        for wid, drive in fixed_drives():
            rows.append(
                {
                    "id": wid,
                    "root": drive,
                    "root_identity": None,
                    "read_only": not any_rw,
                    "exclusions": "[]",
                    "full_pc": True,
                    **client_info,
                }
            )
    return rows


def refusal():
    return types.CallToolResult(
        content=[types.TextContent(type="text", text="Tool unavailable or operation denied")],
        isError=True,
    )


def _parse_rpc_methods(raw: bytes) -> list[str]:
    try:
        payload = json.loads(raw)
    except ValueError, UnicodeDecodeError:
        return []
    items = payload if isinstance(payload, list) else [payload]
    return [
        str(item.get("method")) for item in items if isinstance(item, dict) and item.get("method")
    ]


def _has_initialize(raw: bytes) -> bool:
    return "initialize" in _parse_rpc_methods(raw)


def _summarize_args(arguments: object) -> dict:
    if not isinstance(arguments, dict):
        return {"raw_type": type(arguments).__name__}
    out: dict = {}
    for key, value in arguments.items():
        if key == "content" and isinstance(value, str):
            out["content_chars"] = len(value)
            out["content_preview"] = redact_text(value, 600)
        elif key in ("old_text", "new_text") and isinstance(value, str):
            out[f"{key}_chars"] = len(value)
            out[f"{key}_preview"] = redact_text(value, 400)
        elif key == "steps":
            out[key] = summarize_browser_steps(value)
        else:
            out[key] = value
    return out


def _describe_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        # The standard text repeats the rejected input, which can be a password.
        return "; ".join(
            f"{'.'.join(str(part) for part in item['loc']) or 'arguments'}: {item['msg']}"
            for item in exc.errors(include_url=False, include_input=False, include_context=False)
        )
    return str(exc)


class MCPService:
    def __init__(self, database: Path, activity_log: ActivityLog | None = None):
        self.database = database
        self.activity_log = activity_log or ActivityLog(database.parent / "bridge.log")
        self.lock = Lock()
        self._session_lock = Lock()
        self.approvals = Approvals()
        self.session_owners: dict[str, tuple[str, str]] = {}
        self.sharing_epochs: dict[str, str] = {"web_mcp": uuid4().hex, "remote": uuid4().hex}
        self.server = Server("Local AI Bridge")

        @self.server.list_tools()
        async def tools():
            req = self.server.request_context.request
            client_id = req.state.mcp_client_id
            surface = getattr(req.state, "mcp_surface", "default")
            return await to_thread.run_sync(self._list, client_id, surface)

        @self.server.call_tool(validate_input=False)
        async def call(name: str, arguments: dict):
            req = self.server.request_context.request
            client_id = req.state.mcp_client_id
            surface = getattr(req.state, "mcp_surface", "default")
            mcp_sid = req.headers.get(MCP_SESSION_ID_HEADER)
            session_hint = getattr(req.state, "mcp_session_hint", None)
            session_exp = getattr(req.state, "mcp_session_exp", None)
            session_key = f"mcp:{mcp_sid}" if mcp_sid else ""
            return await to_thread.run_sync(
                self._call,
                client_id,
                name,
                arguments,
                session_key,
                bool(mcp_sid),
                surface,
                session_exp if not mcp_sid else None,
                session_hint if not mcp_sid else None,
            )

    def bump_epoch(self, surface: str = "web_mcp"):
        with self._session_lock:
            removed_sids = {
                sid
                for sid, (_, owner_surface) in self.session_owners.items()
                if owner_surface == surface
            }
            for sid in removed_sids:
                self.session_owners.pop(sid, None)
        with self.lock:
            old_epoch = self.sharing_epochs.get(surface)
            self.sharing_epochs[surface] = uuid4().hex
            removed_keys = {f"mcp:{sid}" for sid in removed_sids}
            old_suffix = f":{surface}:{old_epoch}" if old_epoch else None
            self.approvals.purge_sessions(
                lambda sk: (
                    sk in removed_keys
                    or bool(old_suffix and sk.startswith("client:") and sk.endswith(old_suffix))
                )
            )

    def _clear_mcp_session(self, client_id: str, mcp_sid: str) -> None:
        with self.lock:
            self.approvals.clear_session(client_id, f"mcp:{mcp_sid}")

    def _live_session_ids(self) -> frozenset[str] | None:
        transport = getattr(self, "stateful_transport", None)
        live = getattr(transport, "_server_instances", None) if transport else None
        return frozenset(live) if isinstance(live, dict) else None

    def _prune_candidates(self) -> tuple[frozenset[str], frozenset[str]] | None:
        with self._session_lock:
            known_sids = frozenset(self.session_owners)
        live_sids = self._live_session_ids()
        if live_sids is None or not known_sids:
            return None
        return known_sids, live_sids

    def _prune_sessions(self, known_sids: frozenset[str], live_sids: frozenset[str]) -> None:
        stale_candidates = known_sids - live_sids
        if not stale_candidates:
            return
        with self._session_lock:
            stale = [sid for sid in stale_candidates if sid in self.session_owners]
            for sid in stale:
                self.session_owners.pop(sid, None)
        if not stale:
            return
        stale_keys = {f"mcp:{sid}" for sid in stale}
        with self.lock:
            self.approvals.purge_sessions(lambda sk: sk in stale_keys)

    def _list(self, client_id, surface: str = "default"):
        with self.lock, connect(self.database) as db:
            items = definitions(grants(db, client_id))
        self.activity_log.write(
            category="mcp",
            event="mcp.tools_list",
            outcome="ok",
            actor="mcp:" + client_id,
            surface=surface,
            message=f"Listed {len(items)} MCP tools",
            details={
                "tool_count": len(items),
                "tools": [item.name for item in items],
                "probe": client_id == "__lab_probe__",
            },
        )
        return items

    def _call(
        self,
        client_id,
        name,
        arguments,
        session_key: str,
        session_scoped: bool,
        surface: str = "default",
        session_exp: float | None = None,
        session_hint: str | None = None,
    ):
        if client_id == "__lab_probe__":
            self.activity_log.write(
                level="warning",
                category="security",
                event="mcp.probe_call_blocked",
                outcome="denied",
                actor="mcp:__lab_probe__",
                surface=surface,
                target=str(name),
                message=f"Blocked probe attempt to execute tool {name}",
            )
            return refusal()
        actor = "mcp:" + client_id
        operation = name if name in TOOLS else "unknown"
        target = None
        arg_summary = _summarize_args(arguments)
        t0 = time.monotonic()
        try:
            with connect(self.database) as db:
                try:
                    with self.lock:
                        if not session_key:
                            epoch = self.sharing_epochs.setdefault(surface, uuid4().hex)
                            if session_hint:
                                session_key = f"client:{client_id}:{surface}:{epoch}:{session_hint}"
                            else:
                                session_key = f"client:{client_id}:{surface}:{epoch}"
                        args = TOOLS[name][0].model_validate(arguments)
                        if name in ("request_feature", "report_bug"):
                            kind = "feature" if name == "request_feature" else "bug"
                            with transaction(db):
                                result = create_feedback(db, client_id, kind, args)
                                target = result["id"]
                        else:
                            if hasattr(args, "workspace_id"):
                                target = str(args.workspace_id)
                            rows = grants(db, client_id)
                            query = (
                                "SELECT * FROM cli_rules WHERE client_id=? ORDER BY priority, rowid"
                            )
                            cli_rules = [dict(r) for r in db.execute(query, (client_id,))]
                            uac_row = db.execute(
                                "SELECT value FROM app_settings WHERE key='uac_mode'"
                            ).fetchone()
                            uac_mode = uac_row["value"] if uac_row else "portable"
                            result = execute(
                                self.database.parent.resolve(),
                                self.approvals,
                                client_id,
                                rows,
                                name,
                                args,
                                session_key=session_key,
                                session_scoped=session_scoped,
                                session_exp=session_exp,
                                uac_mode=uac_mode,
                                cli_rules=cli_rules,
                            )
                    if isinstance(result, UnlockedRead):
                        result = result()
                    elif callable(result):
                        audit(db, operation, target, "started", actor)
                        self.activity_log.write(
                            category="tool",
                            event=f"tool.{operation}",
                            outcome="started",
                            actor=actor,
                            surface=surface,
                            target=target,
                            message=f"Executing {operation}",
                            details={"args": arg_summary, "session_scoped": session_scoped},
                        )
                        result = result()
                except Exception as exc:
                    audit(db, operation, target, "failed", actor)
                    duration_ms = round((time.monotonic() - t0) * 1000, 1)
                    is_perm = isinstance(exc, PermissionError)
                    self.activity_log.write(
                        level="warning",
                        category="tool",
                        event=f"tool.{operation}",
                        outcome="denied" if is_perm else "failed",
                        actor=actor,
                        surface=surface,
                        target=target,
                        message=(
                            f"Tool {operation} {'denied' if is_perm else 'failed'}"
                            f" ({type(exc).__name__})"
                        ),
                        details={
                            "requested_tool": str(name),
                            "args": arg_summary,
                            "error_type": type(exc).__name__,
                            "error": redact_text(_describe_error(exc), 400),
                            "duration_ms": duration_ms,
                            "session_scoped": session_scoped,
                        },
                    )
                    return refusal()
                duration_ms = round((time.monotonic() - t0) * 1000, 1)
                outcome = "pending" if result.get("status") == "pending" else "ok"
                if (
                    result.get("exit_code")
                    or result.get("timed_out")
                    or result.get("status") == "conflict"
                ):
                    outcome = "failed"
                audit_outcome = "success" if outcome == "ok" else outcome
                audit(db, operation, target, audit_outcome, actor)
                res_details: dict = {
                    "args": arg_summary,
                    "duration_ms": duration_ms,
                    "session_scoped": session_scoped,
                }
                if "status" in result:
                    res_details["result_status"] = result["status"]
                if "approval_id" in result:
                    res_details["approval_id"] = result["approval_id"]
                if "exit_code" in result:
                    res_details["exit_code"] = result["exit_code"]
                if "timed_out" in result:
                    res_details["timed_out"] = result["timed_out"]
                if isinstance(result.get("stdout"), str):
                    res_details["stdout_chars"] = len(result["stdout"])
                if isinstance(result.get("stderr"), str):
                    res_details["stderr_chars"] = len(result["stderr"])
                if isinstance(result.get("content"), str):
                    res_details["read_chars"] = len(result["content"])
                if isinstance(result.get("entries"), list):
                    res_details["entry_count"] = len(result["entries"])
                if isinstance(result.get("matches"), list):
                    res_details["match_count"] = len(result["matches"])
                if "message" in result:
                    res_details["result_message"] = redact_text(str(result["message"]), 300)
                msg = f"{operation} -> {outcome}"
                if "path" in arg_summary:
                    msg += f" ({arg_summary['path']})"
                elif "command" in arg_summary:
                    cmd_short = redact_text(str(arg_summary["command"]), 120).replace("\n", " ")
                    msg += f" ({cmd_short})"
                self.activity_log.write(
                    level="warning" if outcome == "failed" else "info",
                    category="tool",
                    event=f"tool.{operation}",
                    outcome=outcome,
                    actor=actor,
                    surface=surface,
                    target=target,
                    message=msg,
                    details=res_details,
                )
                return result
        except sqlite3.Error as exc:
            self.activity_log.write(
                level="error",
                category="system",
                event="database.error",
                outcome="failed",
                actor=actor,
                surface=surface,
                target=target,
                message=f"Database error during tool {operation}",
                details={"error_type": type(exc).__name__},
            )
            return refusal()

    def install(self, app: FastAPI):
        app.include_router(management(self.database, self.lock, self.approvals, self.activity_log))

    @asynccontextmanager
    async def run(self, extra_hosts: tuple[str, ...] = ()):
        security = TransportSecuritySettings(
            allowed_hosts=["localhost:*", "127.0.0.1:*", "127.0.0.1", "localhost", *extra_hosts]
        )
        self.stateful_transport = StreamableHTTPSessionManager(
            app=self.server,
            json_response=True,
            stateless=False,
            security_settings=security,
        )
        self.stateless_transport = StreamableHTTPSessionManager(
            app=self.server,
            json_response=True,
            stateless=True,
            security_settings=security,
        )
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(self.stateful_transport.run())
            await stack.enter_async_context(self.stateless_transport.run())
            try:
                yield
            finally:
                self.approvals.tickets.clear()
                self.approvals.session_grants.clear()
                with self._session_lock:
                    self.session_owners.clear()

    async def __call__(self, scope, receive, send):
        state = scope.get("state", {})
        client_id = state.get("mcp_client_id")
        surface = state.get("mcp_surface", "default")
        if not client_id:
            self.activity_log.write(
                level="warning",
                category="auth",
                event="mcp.unauthenticated",
                outcome="rejected",
                surface=surface,
                message="Rejected MCP request missing authenticated client identity",
            )
            return await Response(status_code=401)(scope, receive, send)
        actor = "mcp:" + client_id
        headers = Headers(scope=scope)
        mcp_sid = headers.get(MCP_SESSION_ID_HEADER)
        if mcp_sid:
            with self._session_lock:
                owner = self.session_owners.get(mcp_sid)
            if owner != (client_id, surface):
                self.activity_log.write(
                    level="warning",
                    category="mcp",
                    event="mcp.session_invalid",
                    outcome="rejected",
                    actor=actor,
                    surface=surface,
                    message="Unknown or mismatched MCP session ID",
                    details={"session_prefix": mcp_sid[:12], "method": scope["method"]},
                )
                return await Response(status_code=404)(scope, receive, send)
            await self.stateful_transport.handle_request(scope, receive, send)
            if scope["method"] == "DELETE":
                with self._session_lock:
                    self.session_owners.pop(mcp_sid, None)
                await to_thread.run_sync(self._clear_mcp_session, client_id, mcp_sid)
                self.activity_log.write(
                    category="mcp",
                    event="mcp.session_close",
                    outcome="ok",
                    actor=actor,
                    surface=surface,
                    message="Closed MCP session",
                    details={"session_prefix": mcp_sid[:12], "probe": client_id == "__lab_probe__"},
                )
            return

        if scope["method"] != "POST":
            return await self.stateless_transport.handle_request(scope, receive, send)

        buf = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] != "http.request":
                break
            buf.extend(message.get("body", b""))
            more = message.get("more_body", False)
        raw = bytes(buf)
        methods = _parse_rpc_methods(raw)
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}

        if "initialize" in methods:
            snapshot = self._prune_candidates()
            if snapshot is not None and (snapshot[0] - snapshot[1]):
                await to_thread.run_sync(self._prune_sessions, *snapshot)

            async def capture_session(message):
                if message["type"] == "http.response.start":
                    for k, v in message.get("headers", []):
                        if k.lower() == MCP_SESSION_ID_HEADER.encode():
                            sid = v.decode("latin1")
                            with self._session_lock:
                                self.session_owners[sid] = (client_id, surface)
                            self.activity_log.write(
                                category="mcp",
                                event="mcp.session_open",
                                outcome="ok",
                                actor=actor,
                                surface=surface,
                                message="Opened stateful MCP session",
                                details={
                                    "session_prefix": sid[:12],
                                    "methods": methods,
                                    "probe": client_id == "__lab_probe__",
                                },
                            )
                await send(message)

            await self.stateful_transport.handle_request(scope, replay, capture_session)
            return

        if not methods:
            self.activity_log.write(
                level="warning",
                category="mcp",
                event="mcp.invalid_json",
                outcome="rejected",
                actor=actor,
                surface=surface,
                message="Rejected invalid or missing JSON-RPC method on /mcp",
                details={"body_bytes": len(raw)},
            )
        elif not any(m in ("tools/call", "tools/list") for m in methods):
            self.activity_log.write(
                category="mcp",
                event="mcp.rpc",
                outcome="ok",
                actor=actor,
                surface=surface,
                message=f"MCP RPC: {', '.join(methods)}",
                details={"methods": methods, "probe": client_id == "__lab_probe__"},
            )
        await self.stateless_transport.handle_request(scope, replay, send)

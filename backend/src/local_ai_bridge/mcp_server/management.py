import json
from contextlib import ExitStack
from pathlib import Path
from sqlite3 import Connection
from typing import Literal
from uuid import UUID, uuid4

import pywintypes
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..activity_log import summarize_browser_steps
from ..database import connect, transaction
from . import desktop
from .cli_policy import DEFAULT_CLI_RULES, validate_regex
from .permissions import FILE_ERRORS, TierLevel, fixed_drives, lock_root

GrantMode = Literal["deny", "ask", "allow_forever"]
CliTier = Literal["none", "read_only", "scoped", "full"]
DecisionKind = Literal["deny", "once", "session", "forever"]


def _uac_http_error(exc: Exception, default_status: int) -> HTTPException:
    if isinstance(exc, pywintypes.error):
        if exc.winerror == 1223:
            return HTTPException(409, "UAC prompt was cancelled.")
        return HTTPException(default_status, exc.strerror or str(exc))
    if isinstance(exc, PermissionError):
        return HTTPException(409, str(exc))
    return HTTPException(default_status, str(exc))


def audit(db: Connection, operation: str, target: str | None, outcome="success", actor="admin"):
    db.execute(
        "INSERT INTO audit_events(actor,operation,target_id,outcome) VALUES (?,?,?,?)",
        (actor, "mcp." + operation, target, outcome),
    )


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


class Policy(Strict):
    read_only: bool
    exclusions: list[str] = Field(max_length=64)

    @field_validator("exclusions")
    @classmethod
    def basenames(cls, names):
        for name in names:
            if (
                not name
                or len(name) > 255
                or not name.isprintable()
                or any(ch in name for ch in r'\/:*?"<>|')
                or name.endswith(".")
            ):
                raise ValueError
        return names


class Workspace(Policy):
    root: str = Field(min_length=1, max_length=1024)
    read_only: bool = True
    exclusions: list[str] = Field(default_factory=list, max_length=64)


class CliRuleInput(Strict):
    effect: Literal["allow", "deny"]
    target: Literal["normal", "admin", "both"]
    match_type: Literal["exact", "starts_with", "ends_with", "regex"]
    pattern: str = Field(min_length=1, max_length=512)

    @model_validator(mode="after")
    def check_pattern(self):
        if self.match_type == "regex":
            validate_regex(self.pattern)
        return self


class CliRulesBody(Strict):
    rules: list[CliRuleInput] = Field(max_length=100)


class Grants(Strict):
    workspace_ids: list[str] = Field(default_factory=list, max_length=64)
    write_mode: GrantMode | None = None
    command_mode: GrantMode | None = None
    admin_mode: GrantMode | None = None
    browser_mode: GrantMode | None = None
    tier_workspaces: TierLevel | None = None
    tier_user_files: TierLevel | None = None
    tier_system: TierLevel = "none"
    tier_ssh_secrets: TierLevel = "none"
    tier_browser_data: TierLevel = "none"
    tier_databases: TierLevel = "none"
    normal_cli_tier: CliTier | None = None
    admin_cli_tier: CliTier | None = None
    cli_rules: list[CliRuleInput] | None = Field(default=None, max_length=100)

    def resolved(self) -> dict:
        write_mode = self.write_mode or "deny"
        command_mode = self.command_mode or "deny"
        admin_mode = self.admin_mode or "deny"
        browser_mode = self.browser_mode or "deny"

        normal_cli = self.normal_cli_tier
        if self.command_mode == "deny":
            command_mode = "deny"
            normal_cli = "none"
        elif normal_cli is None:
            normal_cli = "full" if command_mode != "deny" else "none"
        elif normal_cli == "none":
            command_mode = "deny"
        elif self.command_mode is None:
            command_mode = "ask"

        admin_cli = self.admin_cli_tier
        if self.admin_mode == "deny":
            admin_mode = "deny"
            admin_cli = "none"
        elif admin_cli is None:
            admin_cli = "full" if admin_mode != "deny" else "none"
        elif admin_cli == "none":
            admin_mode = "deny"
        elif self.admin_mode is None:
            admin_mode = "ask"

        tier_workspaces = self.tier_workspaces
        if tier_workspaces is None:
            tier_workspaces = "read_write" if write_mode != "deny" else "read"

        tier_user_files = self.tier_user_files or "none"

        return {
            "write_mode": write_mode,
            "command_mode": command_mode,
            "admin_mode": admin_mode,
            "browser_mode": browser_mode,
            "normal_cli_tier": normal_cli,
            "admin_cli_tier": admin_cli,
            "tier_workspaces": tier_workspaces,
            "tier_user_files": tier_user_files,
            "tier_system": self.tier_system,
            "tier_ssh_secrets": self.tier_ssh_secrets,
            "tier_browser_data": self.tier_browser_data,
            "tier_databases": self.tier_databases,
        }


class NewClient(Grants):
    label: str = Field(min_length=1, max_length=80, pattern=r"^[^\x00-\x1f\x7f]+$")

    @model_validator(mode="after")
    def require_scope(self):
        cfg = self.resolved()
        has_full_pc = any(
            cfg[k] != "none"
            for k in (
                "tier_user_files",
                "tier_system",
                "tier_ssh_secrets",
                "tier_browser_data",
                "tier_databases",
            )
        )
        if not self.workspace_ids and not has_full_pc:
            raise ValueError("Select at least one workspace or enable Full PC access")
        return self


def write_cli_rules(db, client_id: str, rules: list[dict]):
    db.execute("DELETE FROM cli_rules WHERE client_id=?", (client_id,))
    db.executemany(
        "INSERT INTO cli_rules(id,client_id,priority,effect,target,match_type,pattern) "
        "VALUES(?,?,?,?,?,?,?)",
        [
            (
                str(uuid4()),
                client_id,
                idx,
                rule["effect"],
                rule["target"],
                rule["match_type"],
                rule["pattern"],
            )
            for idx, rule in enumerate(rules)
        ],
    )


def set_grants(db, key, body: Grants):
    ids = set(body.workspace_ids)
    if len(ids) != len(body.workspace_ids) or ids - {w["id"] for w in workspaces(db)}:
        raise HTTPException(422, "Choose distinct, registered workspaces")
    cfg = body.resolved()
    if not db.execute(
        """UPDATE mcp_clients SET
        write_mode=?,command_mode=?,admin_mode=?,browser_mode=?,
        tier_workspaces=?,tier_user_files=?,tier_system=?,
        tier_ssh_secrets=?,tier_browser_data=?,tier_databases=?,
        normal_cli_tier=?,admin_cli_tier=?
        WHERE id=? AND revoked_at IS NULL""",
        (
            cfg["write_mode"],
            cfg["command_mode"],
            cfg["admin_mode"],
            cfg["browser_mode"],
            cfg["tier_workspaces"],
            cfg["tier_user_files"],
            cfg["tier_system"],
            cfg["tier_ssh_secrets"],
            cfg["tier_browser_data"],
            cfg["tier_databases"],
            cfg["normal_cli_tier"],
            cfg["admin_cli_tier"],
            key,
        ),
    ).rowcount:
        raise HTTPException(404, "Active client not found")
    db.execute("DELETE FROM mcp_grants WHERE client_id=?", (key,))
    db.executemany("INSERT INTO mcp_grants VALUES(?,?)", [(key, wid) for wid in body.workspace_ids])
    if body.cli_rules is not None:
        write_cli_rules(db, key, [r.model_dump() for r in body.cli_rules])


def create_identity(db, key, kind, body: NewClient):
    db.execute(
        "INSERT INTO mcp_clients(id,label,subject) VALUES(?,?,?)",
        (key, body.label, kind + ":" + key),
    )
    set_grants(db, key, body)
    if body.cli_rules is None:
        write_cli_rules(db, key, DEFAULT_CLI_RULES)


class Decision(Strict):
    decision: DecisionKind


class UACModeBody(Strict):
    mode: Literal["portable", "task"]


FeedbackKind = Literal["feature", "bug"]
FeedbackStatus = Literal["open", "in_progress", "resolved", "dismissed"]


class FeedbackStatusBody(Strict):
    status: FeedbackStatus


def create_feedback(db: Connection, client_id: str, kind: FeedbackKind, args) -> dict:
    if not db.execute(
        "SELECT 1 FROM mcp_clients WHERE id=? AND revoked_at IS NULL", (client_id,)
    ).fetchone():
        raise PermissionError
    key = str(uuid4())
    severity = args.severity if kind == "bug" else None
    priority = args.priority if kind == "feature" else None
    db.execute(
        """INSERT INTO feedback(
            id, kind, client_id, title, description, details, severity, priority, category
        ) VALUES (?,?,?,?,?,?,?,?,?)""",
        (
            key,
            kind,
            client_id,
            args.title,
            args.description,
            args.details,
            severity,
            priority,
            args.category,
        ),
    )
    payload = {"status": "submitted", "id": key, "kind": kind, "item_status": "open"}
    if kind == "bug":
        payload["severity"] = severity
    else:
        payload["priority"] = priority
    return payload


def feedback_items(
    db: Connection, kind: FeedbackKind | None = None, status: FeedbackStatus | None = None
) -> list[dict]:
    clauses: list[str] = []
    params: list[str] = []
    if kind is not None:
        clauses.append("kind=?")
        params.append(kind)
    if status is not None:
        clauses.append("status=?")
        params.append(status)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    return [
        dict(row)
        for row in db.execute(
            f"SELECT * FROM feedback{where} ORDER BY created_at DESC, rowid DESC LIMIT 200",
            params,
        )
    ]


def workspaces(db):
    return [
        dict(
            id=row["id"],
            root=row["root"],
            read_only=bool(row["read_only"]),
            exclusions=json.loads(row["exclusions"]),
        )
        for row in db.execute("SELECT * FROM workspaces ORDER BY root")
    ]


def clients(db, approvals=None):
    web = {
        row["mcp_id"]: row["client_id"]
        for row in db.execute("SELECT mcp_id,client_id FROM web_clients")
    }
    grants: dict[str, list[str]] = {}
    for row in db.execute("SELECT * FROM mcp_grants ORDER BY rowid"):
        grants.setdefault(row["client_id"], []).append(row["workspace_id"])
    rules_map: dict[str, list[dict]] = {}
    for row in db.execute("SELECT * FROM cli_rules ORDER BY priority, rowid"):
        rules_map.setdefault(row["client_id"], []).append(
            {
                "id": row["id"],
                "effect": row["effect"],
                "target": row["target"],
                "match_type": row["match_type"],
                "pattern": row["pattern"],
            }
        )
    result = []
    for row in db.execute("SELECT * FROM mcp_clients ORDER BY rowid"):
        result.append(
            dict(
                id=row["id"],
                label=row["label"],
                web_client_id=web.get(row["id"]),
                revoked_at=row["revoked_at"],
                workspace_ids=grants.get(row["id"], []),
                write_mode=row["write_mode"],
                command_mode=row["command_mode"],
                admin_mode=row["admin_mode"],
                browser_mode=row["browser_mode"],
                tier_workspaces=row["tier_workspaces"],
                tier_user_files=row["tier_user_files"],
                tier_system=row["tier_system"],
                tier_ssh_secrets=row["tier_ssh_secrets"],
                tier_browser_data=row["tier_browser_data"],
                tier_databases=row["tier_databases"],
                normal_cli_tier=row["normal_cli_tier"],
                admin_cli_tier=row["admin_cli_tier"],
                cli_rules=rules_map.get(row["id"], []),
                active_session_grants=approvals.session_categories(row["id"]) if approvals else [],
            )
        )
    return result


def loggable_command(action):
    if action.tool != "browser_task" or action.command is None:
        return action.command
    request = json.loads(action.command)
    return {**request, "steps": summarize_browser_steps(request["steps"])}


def management(database, lock, approvals, activity_log=None):
    router = APIRouter(prefix="/api/v1")

    def log_event(
        *,
        level: str = "info",
        category: str = "admin",
        event: str,
        outcome: str = "ok",
        target: str | None = None,
        message: str = "",
        details: dict | None = None,
    ) -> None:
        if activity_log is not None:
            activity_log.write(
                level=level,
                category=category,
                event=event,
                outcome=outcome,
                actor="admin",
                target=target,
                message=message,
                details=details,
            )

    @router.get("/workspaces")
    def list_workspaces():
        with connect(database) as db:
            return workspaces(db)

    @router.post("/workspaces", status_code=201)
    def create_workspace(body: Workspace):
        root = Path(body.root)
        with lock, ExitStack() as stack, connect(database) as db, transaction(db):
            try:
                identity = lock_root(stack, root, database.parent.resolve())
            except FILE_ERRORS:
                raise HTTPException(422, "Select an existing local project folder") from None
            for existing in workspaces(db):
                other = Path(existing["root"])
                if root.is_relative_to(other) or other.is_relative_to(root):
                    raise HTTPException(409, "Workspace roots cannot overlap")
            key = str(uuid4())
            db.execute(
                "INSERT INTO workspaces(id,root,root_identity,read_only,exclusions)"
                " VALUES (?,?,?,?,?)",
                (key, str(root), identity, body.read_only, json.dumps(body.exclusions)),
            )
            audit(db, "workspace.create", key)
        log_event(
            event="workspace.create",
            target=key,
            message=f"Added workspace {root}",
            details={"root": str(root), "read_only": body.read_only, "exclusions": body.exclusions},
        )
        return dict(body.model_dump(), root=str(root), id=key)

    @router.patch("/workspaces/{workspace_id}")
    def update_workspace(workspace_id: UUID, body: Policy):
        key = str(workspace_id)
        with lock, connect(database) as db, transaction(db):
            cursor = db.execute(
                "UPDATE workspaces SET read_only=?,exclusions=? WHERE id=?",
                (body.read_only, json.dumps(body.exclusions), key),
            )
            if not cursor.rowcount:
                raise HTTPException(404, "Workspace not found")
            approvals.cancel(workspace_id=key)
            audit(db, "workspace.policy", key)
            result = next(w for w in workspaces(db) if w["id"] == key)
        log_event(
            event="workspace.policy",
            target=key,
            message=f"Updated workspace policy for {result['root']}",
            details={"read_only": body.read_only, "exclusions": body.exclusions},
        )
        return result

    @router.delete("/workspaces/{workspace_id}", status_code=204)
    def remove_workspace(workspace_id: UUID):
        key = str(workspace_id)
        with lock, connect(database) as db, transaction(db):
            if not db.execute("DELETE FROM workspaces WHERE id=?", (key,)).rowcount:
                raise HTTPException(404, "Workspace not found")
            approvals.cancel(workspace_id=key)
            audit(db, "workspace.remove", key)
        log_event(event="workspace.remove", target=key, message=f"Removed workspace {key}")
        return Response(status_code=204)

    @router.get("/mcp/clients")
    def list_clients(request: Request):
        with lock, connect(database) as db:
            return [
                {**c, "remote": c["id"] in request.app.state.remote_clients}
                for c in clients(db, approvals)
            ]

    @router.post("/mcp/remote-identities", status_code=201)
    def create_remote(body: NewClient):
        with lock, connect(database) as db, transaction(db):
            key = str(uuid4())
            create_identity(db, key, "remote", body)
            audit(db, "remote.create", key)
        log_event(
            event="remote.create",
            target=key,
            message=f"Created remote identity '{body.label}'",
            details={"label": body.label},
        )
        return {"id": key}

    @router.put("/mcp/clients/{client_id}/permissions")
    def permissions(client_id: UUID, body: Grants):
        key = str(client_id)
        with lock, connect(database) as db, transaction(db):
            set_grants(db, key, body)
            approvals.cancel(client_id=key)
            audit(db, "permissions.update", key)
        log_event(
            category="grant",
            event="permissions.update",
            target=key,
            message=f"Updated permissions for client {key}",
            details=body.resolved(),
        )
        return {"id": key}

    @router.get("/mcp/cli-rules/defaults")
    def default_cli_rules():
        return DEFAULT_CLI_RULES

    @router.put("/mcp/clients/{client_id}/cli-rules")
    def replace_cli_rules(client_id: UUID, body: CliRulesBody):
        key = str(client_id)
        with lock, connect(database) as db, transaction(db):
            if not db.execute(
                "SELECT 1 FROM mcp_clients WHERE id=? AND revoked_at IS NULL", (key,)
            ).fetchone():
                raise HTTPException(404, "Active client not found")
            write_cli_rules(db, key, [r.model_dump() for r in body.rules])
            approvals.cancel(client_id=key)
            audit(db, "cli_rules.update", key)
        log_event(
            category="grant",
            event="cli_rules.update",
            target=key,
            message=f"Replaced {len(body.rules)} CLI rule(s) for client {key}",
            details={"count": len(body.rules)},
        )
        return {"id": key, "count": len(body.rules)}

    @router.delete("/mcp/clients/{client_id}/session-grants", status_code=204)
    def clear_session_grants(client_id: UUID):
        key = str(client_id)
        with lock, connect(database) as db, transaction(db):
            approvals.clear_session(key)
            audit(db, "session_grants.clear", key)
        log_event(
            category="grant",
            event="session_grants.clear",
            target=key,
            message=f"Cleared all session grants for client {key}",
        )
        return Response(status_code=204)

    @router.delete("/mcp/clients/{client_id}/session-grants/{category}", status_code=204)
    def revoke_session_grant_category(
        client_id: UUID, category: Literal["write", "command", "admin", "browser"]
    ):
        key = str(client_id)
        with lock, connect(database) as db, transaction(db):
            approvals.clear_session_category(key, category)
            audit(db, "session_grants.revoke", f"{key}:{category}")
        log_event(
            category="grant",
            event="session_grants.revoke",
            target=f"{key}:{category}",
            message=f"Revoked '{category}' session grant for client {key}",
        )
        return Response(status_code=204)

    @router.get("/mcp/grants")
    def active_grants():
        with lock:
            sessions = approvals.active_session_grants_detail()
            one_time = approvals.approved_unconsumed()
        drives = dict(fixed_drives()) if one_time else {}
        return {
            "session_grants": sessions,
            "one_time_approvals": [
                {
                    **item,
                    **(
                        {"workspace_label": f"Full PC ({drives[item['workspace_id']]})"}
                        if item["workspace_id"] in drives
                        else {}
                    ),
                }
                for item in one_time
            ],
        }

    @router.delete("/mcp/approvals/{ticket_id}", status_code=204)
    def cancel_approval(ticket_id: UUID):
        key = str(ticket_id)
        with lock, connect(database) as db, transaction(db):
            ticket = approvals.cancel_ticket(key)
            if not ticket:
                raise HTTPException(404, "Approval not found or already consumed")
            audit(db, "approval.cancel", key)
        log_event(
            category="approval",
            event="approval.cancel",
            target=key,
            message=f"Cancelled approval ticket for {ticket.action.tool}",
            details={
                "client_id": ticket.action.client_id,
                "tool": ticket.action.tool,
                "path": ticket.action.path,
            },
        )
        return Response(status_code=204)

    @router.delete("/mcp/clients/{client_id}", status_code=204)
    async def revoke(client_id: UUID, request: Request):
        key = str(client_id)
        with lock, connect(database) as db, transaction(db):
            cursor = db.execute(
                "UPDATE mcp_clients SET revoked_at=CURRENT_TIMESTAMP"
                " WHERE id=? AND revoked_at IS NULL",
                (key,),
            )
            if not cursor.rowcount:
                raise HTTPException(404, "Active client not found")
            approvals.cancel(client_id=key)
            request.app.state.web_mcp.forget(key)
            db.execute("DELETE FROM web_clients WHERE mcp_id=?", (key,))
            audit(db, "client.revoke", key)
        log_event(
            category="grant",
            event="client.revoke",
            target=key,
            message=f"Revoked MCP client {key}",
        )
        return Response(status_code=204)

    @router.get("/mcp/approvals")
    def pending_approvals():
        with lock:
            items = approvals.pending()
        if not items:
            return items
        drives = dict(fixed_drives())
        return [
            {
                **item,
                **(
                    {"workspace_label": f"Full PC ({drives[item['workspace_id']]})"}
                    if item["workspace_id"] in drives
                    else {}
                ),
            }
            for item in items
        ]

    @router.post("/mcp/approvals/{ticket_id}")
    def decide(ticket_id: UUID, body: Decision):
        choice = body.decision
        with lock:
            ticket = None
            try:
                with connect(database) as db, transaction(db):
                    ticket = approvals.decide(str(ticket_id), choice, apply_session=False)
                    if not ticket:
                        raise HTTPException(404, "Approval expired or already resolved")
                    if choice == "forever" and ticket.category in (
                        "write",
                        "command",
                        "admin",
                        "browser",
                    ):
                        col = f"{ticket.category}_mode"
                        db.execute(
                            f"UPDATE mcp_clients SET {col}='allow_forever'"
                            " WHERE id=? AND revoked_at IS NULL",
                            (ticket.action.client_id,),
                        )
                    audit(
                        db,
                        "approval." + ticket.action.tool,
                        ticket.action.workspace_id,
                        choice if choice != "deny" else "denied",
                    )
            except Exception:
                if ticket is not None:
                    ticket.status = "denied"
                raise
            if choice == "session":
                approvals.grant_session(
                    ticket.action.client_id,
                    ticket.session_key,
                    ticket.category,
                    expires_at=ticket.session_exp,
                )
            if choice in ("session", "forever"):
                approvals.tickets.pop(str(ticket_id), None)
        log_event(
            category="approval",
            event=f"approval.{ticket.action.tool}",
            outcome="denied" if choice == "deny" else "ok",
            target=ticket.action.workspace_id,
            message=f"Approval decision '{choice}' for {ticket.action.tool} ({ticket.action.path})",
            details={
                "ticket_id": str(ticket_id),
                "decision": choice,
                "client_id": ticket.action.client_id,
                "category": ticket.category,
                "tool": ticket.action.tool,
                "path": ticket.action.path,
                "command": loggable_command(ticket.action),
            },
        )
        return {"status": ticket.status, "decision": choice}

    @router.get("/system/uac")
    def get_uac():
        with connect(database) as db:
            return desktop.uac_status(db, database.parent.resolve())

    @router.put("/system/uac")
    def set_uac(body: UACModeBody):
        data_dir = database.parent.resolve()
        with connect(database) as db:
            current = desktop.uac_status(db, data_dir)
        if body.mode == "task" and (not current["task_eligible"] or not current["task_registered"]):
            raise HTTPException(
                409,
                current["reason"] or "Register the Program Files Scheduled Task first.",
            )
        if current["mode"] != body.mode:
            desktop.stop_admin_helper()
        with connect(database) as db, transaction(db):
            db.execute(
                "INSERT OR REPLACE INTO app_settings(key, value) VALUES('uac_mode', ?)",
                (body.mode,),
            )
            audit(db, "uac.mode", body.mode)
            result = desktop.uac_status(db, data_dir)
        log_event(
            category="uac",
            event="uac.mode",
            target=body.mode,
            message=f"Set UAC helper mode to {body.mode}",
        )
        return result

    @router.post("/system/uac/start")
    def start_uac():
        data_dir = database.parent.resolve()
        with connect(database) as db:
            info = desktop.uac_status(db, data_dir)
        try:
            desktop.start_admin_helper(data_dir, info["mode"])
        except (PermissionError, RuntimeError, TimeoutError, OSError, pywintypes.error) as exc:
            log_event(
                level="warning",
                category="uac",
                event="uac.start",
                outcome="failed",
                target=info["mode"],
                message=f"Failed to start UAC helper: {type(exc).__name__}",
            )
            raise _uac_http_error(exc, 409) from None
        with connect(database) as db, transaction(db):
            audit(db, "uac.start", info["mode"])
            result = desktop.uac_status(db, data_dir)
        log_event(
            category="uac",
            event="uac.start",
            target=info["mode"],
            message=f"Started UAC helper ({info['mode']})",
        )
        return result

    @router.post("/system/uac/stop")
    def stop_uac():
        data_dir = database.parent.resolve()
        desktop.stop_admin_helper()
        with connect(database) as db, transaction(db):
            audit(db, "uac.stop", None)
            result = desktop.uac_status(db, data_dir)
        log_event(category="uac", event="uac.stop", message="Stopped UAC helper")
        return result

    @router.post("/system/uac/task")
    def install_uac_task():
        data_dir = database.parent.resolve()
        try:
            desktop.configure_uac_task(True, data_dir)
        except (PermissionError, RuntimeError, TimeoutError, OSError, pywintypes.error) as exc:
            log_event(
                level="warning",
                category="uac",
                event="uac.task_install",
                outcome="failed",
                message=f"Failed to register UAC Scheduled Task: {type(exc).__name__}",
            )
            raise _uac_http_error(exc, 503) from None
        with connect(database) as db, transaction(db):
            db.execute("INSERT OR REPLACE INTO app_settings(key, value) VALUES('uac_mode', 'task')")
            audit(db, "uac.task_install", "task")
            result = desktop.uac_status(db, data_dir)
        log_event(
            category="uac",
            event="uac.task_install",
            target="task",
            message="Registered UAC Scheduled Task",
        )
        return result

    @router.delete("/system/uac/task")
    def remove_uac_task():
        data_dir = database.parent.resolve()
        try:
            desktop.configure_uac_task(False, data_dir)
        except (PermissionError, RuntimeError, TimeoutError, OSError, pywintypes.error) as exc:
            log_event(
                level="warning",
                category="uac",
                event="uac.task_remove",
                outcome="failed",
                message=f"Failed to remove UAC Scheduled Task: {type(exc).__name__}",
            )
            raise _uac_http_error(exc, 503) from None
        with connect(database) as db, transaction(db):
            db.execute(
                "INSERT OR REPLACE INTO app_settings(key, value) VALUES('uac_mode', 'portable')"
            )
            audit(db, "uac.task_remove", "portable")
            result = desktop.uac_status(db, data_dir)
        log_event(
            category="uac",
            event="uac.task_remove",
            target="portable",
            message="Removed UAC Scheduled Task and reset mode to portable",
        )
        return result

    @router.get("/feedback")
    def list_feedback(kind: FeedbackKind | None = None, status: FeedbackStatus | None = None):
        with connect(database) as db:
            return feedback_items(db, kind=kind, status=status)

    @router.patch("/feedback/{item_id}")
    def update_feedback(item_id: UUID, body: FeedbackStatusBody):
        key = str(item_id)
        with lock, connect(database) as db, transaction(db):
            cursor = db.execute(
                "UPDATE feedback SET status=? WHERE id=?",
                (body.status, key),
            )
            if not cursor.rowcount:
                raise HTTPException(404, "Feedback item not found")
            audit(db, "feedback.status", key, body.status)
            row = db.execute("SELECT * FROM feedback WHERE id=?", (key,)).fetchone()
            result = dict(row)
        log_event(
            event="feedback.status",
            target=key,
            outcome=body.status,
            message=f"Marked feedback {key} as {body.status}",
        )
        return result

    @router.delete("/feedback/{item_id}", status_code=204)
    def delete_feedback(item_id: UUID):
        key = str(item_id)
        with lock, connect(database) as db, transaction(db):
            if not db.execute("DELETE FROM feedback WHERE id=?", (key,)).rowcount:
                raise HTTPException(404, "Feedback item not found")
            audit(db, "feedback.delete", key)
        log_event(event="feedback.delete", target=key, message=f"Deleted feedback {key}")
        return Response(status_code=204)

    return router

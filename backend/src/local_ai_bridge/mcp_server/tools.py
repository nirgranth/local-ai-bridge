import hashlib
import json
import subprocess
from collections import Counter
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import Literal
from uuid import UUID

import pywintypes
import win32api
import win32con as wc
import win32file as wf
from mcp import types
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import desktop
from .approvals import Action, Approvals
from .cli_policy import allow_cli_command
from .permissions import (
    FILE_ERRORS,
    MAX_FILE,
    AccessTiers,
    effective_level,
    has_standalone_sensitive_tier,
    open_checked,
    read_checked,
    relative_parts,
    scan,
    valid_content,
    workspace,
    write_checked,
)


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UnlockedRead:
    """Wrap read-only directory scans so MCPService releases self.lock before scanning."""

    def __init__(self, fn):
        self.fn = fn

    def __call__(self):
        return self.fn()


class Project(Empty):
    workspace_id: UUID


class Directory(Project):
    path: str = Field(default=".", min_length=1, max_length=1024)


class Search(Directory):
    query: str = Field(min_length=1, max_length=128)


class File(Project):
    path: str = Field(min_length=1, max_length=1024)


class Write(File):
    content: str = Field(max_length=MAX_FILE)


class Command(Directory):
    command: Literal["ver", "count_lines"]


class Edit(File):
    old_text: str = Field(min_length=1, max_length=MAX_FILE)
    new_text: str = Field(max_length=MAX_FILE)


class Shell(Directory):
    command: str = Field(min_length=1, max_length=16384)

    @model_validator(mode="after")
    def no_nulls(self):
        if "\0" in self.command:
            raise ValueError("Null byte not allowed")
        return self


class Admin(Directory):
    command: str | None = Field(default=None, min_length=1, max_length=16384)
    task: Literal["check_windows_image", "verify_system_files", "flush_dns"] | None = None

    @model_validator(mode="after")
    def check_target(self):
        if bool(self.command) == bool(self.task):
            raise ValueError("Provide either command or task")
        if self.command and "\0" in self.command:
            raise ValueError("Null byte not allowed")
        return self


class Step(Empty):
    action: Literal["click", "fill", "wait"]
    selector: str = Field(min_length=1, max_length=300)
    text: str = Field(default="", max_length=500)


class Browser(Project):
    url: str = Field(min_length=1, max_length=2048)
    steps: list[Step] = Field(default_factory=list, max_length=8)


class FeedbackBase(Empty):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=8000)
    details: str | None = Field(default=None, max_length=8000)
    category: str | None = Field(default=None, min_length=1, max_length=120)

    @field_validator("title", "description", mode="before")
    @classmethod
    def strip_required(cls, value):
        return value.strip() if isinstance(value, str) else value

    @field_validator("details", "category", mode="before")
    @classmethod
    def strip_optional(cls, value):
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value

    @model_validator(mode="after")
    def no_nulls(self):
        for value in (self.title, self.description, self.details, self.category):
            if value and "\0" in value:
                raise ValueError("Null byte not allowed")
        return self


class FeatureRequest(FeedbackBase):
    priority: Literal["low", "medium", "high"] = "medium"


class BugReport(FeedbackBase):
    severity: Literal["low", "medium", "high", "critical"] = "medium"


TOOLS = {
    "list_workspaces": (Empty, "List assigned workspace IDs and permissions."),
    "request_feature": (
        FeatureRequest,
        "Submit a feature request for Local AI Bridge for operator review. "
        "Stored locally with title, description, priority, and optional category and details.",
    ),
    "report_bug": (
        BugReport,
        "Report a bug in Local AI Bridge or its MCP tools for operator review. "
        "Stored locally with title, description, severity, and optional category and details.",
    ),
    "list_directory": (Directory, "List visible children of a relative directory."),
    "search_files": (Search, "Find files whose relative paths contain query, ignoring case."),
    "search_text": (
        Search,
        "Find literal text in visible UTF-8 files. Returns line numbers and previews.",
    ),
    "read_file": (File, "Read a small UTF-8 file using its workspace-relative path."),
    "get_project_summary": (Project, "Count visible files and file extensions."),
    "write_file": (Write, "Request creation or replacement of a UTF-8 file."),
    "edit_file": (Edit, "Replace exactly one unique old_text with new_text in a UTF-8 file."),
    "create_directory": (File, "Create one directory below an existing parent."),
    "run_powershell": (
        Shell,
        "Run PowerShell as current user. Path is the working directory. 30s limit.",
    ),
    "run_admin_command": (
        Admin,
        "Run elevated PowerShell command or maintenance task via UAC helper. "
        "Returns stdout, stderr, and exit code.",
    ),
    "browser_task": (
        Browser,
        "Fresh browser, HTTPS or loopback HTTP. CSS click/fill/wait steps. Returns visible text.",
    ),
    "delete_file": (File, "Request deletion of one UTF-8 file."),
    "run_command": (Command, "Request Windows version (ver) or count_lines for a UTF-8 file."),
}
RESTRICTED = {
    "write_file": "write",
    "edit_file": "write",
    "create_directory": "write",
    "delete_file": "write",
    "run_command": "command",
    "run_powershell": "command",
    "run_admin_command": "admin",
    "browser_task": "browser",
}


def mode_for(row, category: str) -> str:
    return row[f"{category}_mode"]


def tiers_for(row) -> AccessTiers:
    return AccessTiers(
        full_pc=bool(row.get("full_pc")),
        workspaces=row["tier_workspaces"],
        user_files=row["tier_user_files"],
        system=row["tier_system"],
        ssh_secrets=row["tier_ssh_secrets"],
        browser_data=row["tier_browser_data"],
        databases=row["tier_databases"],
    )


def _has_read_scope(row) -> bool:
    if row.get("full_pc"):
        return any(
            row[col] != "none"
            for col in (
                "tier_user_files",
                "tier_system",
                "tier_ssh_secrets",
                "tier_browser_data",
                "tier_databases",
            )
        )
    return row["tier_workspaces"] != "none"


def _has_write_scope(row) -> bool:
    if row["read_only"]:
        return False
    if row.get("full_pc"):
        return any(
            row[col] == "read_write"
            for col in (
                "tier_user_files",
                "tier_system",
                "tier_ssh_secrets",
                "tier_browser_data",
                "tier_databases",
            )
        )
    return row["tier_workspaces"] == "read_write"


def allowed(row, name):
    if name not in RESTRICTED:
        return (
            True
            if name in ("list_workspaces", "request_feature", "report_bug")
            else _has_read_scope(row)
        )
    category = RESTRICTED[name]
    if mode_for(row, category) not in ("ask", "allow_forever"):
        return False
    if category == "write":
        return _has_write_scope(row)
    if row["read_only"]:
        if not row.get("full_pc"):
            return False
        if category == "browser":
            return True
        if category == "command":
            return row["normal_cli_tier"] == "read_only"
        if category == "admin":
            return row["admin_cli_tier"] == "read_only"
        return False
    if category == "command":
        return row["normal_cli_tier"] != "none"
    if category == "admin":
        return row["admin_cli_tier"] != "none"
    return True


def needs_approval(
    approvals: Approvals, row, client_id: str, session_key: str, category: str
) -> bool:
    if mode_for(row, category) == "allow_forever":
        return False
    return not approvals.has_session_grant(client_id, session_key, category)


def definitions(rows):
    result = []
    for name, (model, description) in TOOLS.items():
        if name in RESTRICTED:
            if not any(allowed(row, name) for row in rows):
                continue
            description += (
                " If pending, ask for Local AI Bridge approval then retry unchanged once."
            )
        result.append(
            types.Tool(name=name, description=description, inputSchema=model.model_json_schema())
        )
    return result


def command_result(command: str, raw: bytes = b""):
    system = Path(win32api.GetSystemDirectory())
    argv = (
        [system / "cmd.exe", "/d", "/c", "ver"]
        if command == "ver"
        else [system / "find.exe", "/v", "/c", ""]
    )
    result = subprocess.run(
        argv,
        input=raw,
        capture_output=True,
        cwd=system,
        timeout=5,
        creationflags=subprocess.CREATE_NO_WINDOW,
        env={"SystemRoot": str(system.parent)},
        check=False,
    )
    output = result.stdout.decode("ascii", errors="replace").strip()
    if command == "count_lines" and result.returncode in (0, 1) and output.isdecimal():
        return {"lines": int(output)}
    if command == "ver" and result.returncode == 0:
        return {"version": output[:256]}
    raise OSError


def file_operation(
    approvals: Approvals,
    action: Action,
    path: Path,
    *,
    category: str,
    require_review: bool,
    session_key: str,
    session_scoped: bool,
    session_exp: float | None = None,
    allow_read_keys: bool = False,
    allow_write_keys: bool = False,
):
    write = action.tool == "write_file"
    edit = action.tool == "edit_file"
    delete = action.tool == "delete_file"
    access = wc.GENERIC_READ
    if edit:
        access |= wc.GENERIC_WRITE
    if write:
        raw = action.content.encode("utf-8")
        valid_content(raw, allow_private_keys=allow_write_keys)
        access |= wc.GENERIC_WRITE
    if delete:
        access |= wc.DELETE
    with ExitStack() as stack:
        try:
            handle, directory, identity = open_checked(stack, path, access)
        except pywintypes.error as exc:
            if exc.winerror != 2 or not write:
                raise
            if require_review and (
                pending := approvals.require(
                    action,
                    "new",
                    category=category,
                    session_key=session_key,
                    session_scoped=session_scoped,
                    session_exp=session_exp,
                )
            ):
                return pending
            handle, _, _ = open_checked(stack, path, access | wc.DELETE, create=True)
            try:
                write_checked(handle, raw)
            except OSError, pywintypes.error:
                wf.SetFileInformationByHandle(handle, wf.FileDispositionInfo, True)
                raise
            return {"status": "created"}

        if directory:
            raise PermissionError
        original = read_checked(handle, allow_private_keys=allow_read_keys)
        if action.tool == "read_file":
            return {"content": original.decode("utf-8")}
        version = identity + ":" + hashlib.sha256(original).hexdigest()
        if edit:
            change = json.loads(action.content)
            text = original.decode("utf-8")
            if text.count(change["old_text"]) != 1:
                return {"status": "conflict", "message": "old_text must occur exactly once"}
            raw = text.replace(change["old_text"], change["new_text"], 1).encode("utf-8")
            valid_content(raw, allow_private_keys=allow_write_keys)
            version += ":" + hashlib.sha256(action.content.encode()).hexdigest()
            action = replace(action, content=raw.decode("utf-8"))
        if require_review and (
            pending := approvals.require(
                action,
                version,
                category=category,
                session_key=session_key,
                session_scoped=session_scoped,
                session_exp=session_exp,
            )
        ):
            return pending
        if delete:
            wf.SetFileInformationByHandle(handle, wf.FileDispositionInfo, True)
            return {"status": "deleted"}
        if write or edit:
            try:
                write_checked(handle, raw)
            except OSError, pywintypes.error:
                write_checked(handle, original)
                raise
            return {"status": "updated"}
        return UnlockedRead(lambda: command_result(action.command, original))


def grep(root, files, query, data, row, excluded, limited, tiers: AccessTiers):
    matches = []
    remaining = 4 * 1024 * 1024
    allow_keys = tiers.ssh_secrets in ("read", "read_write")
    for part in files[:400]:
        try:
            relative = (root / part).relative_to(Path(row["root"])).as_posix()
            with (
                workspace(row, data, relative, excluded, file=True, tiers=tiers) as path,
                ExitStack() as stack,
            ):
                handle, directory, _ = open_checked(stack, path)
                if directory:
                    continue
                raw = read_checked(handle, allow_private_keys=allow_keys)
            remaining -= len(raw)
            for number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
                column = line.casefold().find(query.casefold())
                if column >= 0:
                    start = max(0, column - 60)
                    matches.append(
                        {"path": part, "line": number, "preview": line[start : start + 250]}
                    )
                    if len(matches) >= 100:
                        return {"matches": matches, "truncated": True}
            if remaining <= 0:
                limited = True
                break
        except FILE_ERRORS:
            continue
    return {"matches": matches, "truncated": limited or len(files) > 400}


def execute(
    data: Path,
    approvals: Approvals,
    client_id: str,
    rows,
    name: str,
    args,
    *,
    session_key: str = "",
    session_scoped: bool = False,
    session_exp: float | None = None,
    uac_mode: str = "portable",
    cli_rules: list[dict] | None = None,
):
    rules = cli_rules or []
    if name == "list_workspaces":
        return {
            "workspaces": [
                {
                    "id": row["id"],
                    "name": row["root"] if row.get("full_pc") else Path(row["root"]).name,
                    "full_pc": bool(row.get("full_pc")),
                    "read_only": bool(row["read_only"]),
                    "write_mode": mode_for(row, "write"),
                    "command_mode": mode_for(row, "command"),
                    "admin_mode": mode_for(row, "admin"),
                    "browser_mode": mode_for(row, "browser"),
                    "normal_cli_tier": row["normal_cli_tier"],
                    "admin_cli_tier": row["admin_cli_tier"],
                }
                for row in rows
            ]
        }
    row = next((r for r in rows if r["id"] == str(args.workspace_id)), None)
    if row is None or not allowed(row, name):
        raise PermissionError
    tiers = tiers_for(row)
    excluded = {n.casefold() for n in json.loads(row["exclusions"])}
    relative = getattr(args, "path", ".")
    action = Action(
        client_id,
        row["id"],
        name,
        relative,
        getattr(args, "content", None),
        getattr(args, "command", None),
    )
    if isinstance(args, Edit):
        action = replace(
            action, content=json.dumps({"old_text": args.old_text, "new_text": args.new_text})
        )
    if isinstance(args, Admin):
        cmd_text = args.command or desktop.ADMIN[args.task]
        if not allow_cli_command(row["admin_cli_tier"], cmd_text, "admin", rules):
            raise PermissionError
        action = replace(action, command=cmd_text)
    if isinstance(args, Shell) and not allow_cli_command(
        row["normal_cli_tier"], args.command, "normal", rules
    ):
        raise PermissionError
    if isinstance(args, Command) and not (
        row["normal_cli_tier"] == "read_only"
        or allow_cli_command(row["normal_cli_tier"], args.command, "normal", rules)
    ):
        raise PermissionError
    if isinstance(args, Browser):
        desktop.origin(args.url)
        action = replace(
            action,
            command=json.dumps(args.model_dump(mode="json", exclude={"workspace_id"}), indent=2),
        )
    version_cmd = name == "run_command" and action.command == "ver"
    if version_cmd and relative != ".":
        raise PermissionError
    use_file = isinstance(args, File) or (name == "run_command" and action.command == "count_lines")
    is_file_write = name in ("write_file", "edit_file", "create_directory", "delete_file")
    category = RESTRICTED.get(name, "")
    require_review = bool(category) and needs_approval(
        approvals, row, client_id, session_key, category
    )
    root_version = row.get("root_identity") or row["root"]
    is_list_dir = name == "list_directory"
    allow_standalone_cwd = (
        not use_file
        and not is_file_write
        and tiers.full_pc
        and relative == "."
        and _has_read_scope(row)
        and (version_cmd or isinstance(args, (Shell, Admin, Browser)))
    )
    allow_traverse = is_list_dir or allow_standalone_cwd
    with workspace(
        row,
        data,
        relative,
        excluded,
        file=use_file,
        write=is_file_write,
        tiers=tiers,
        allow_traverse=allow_traverse,
    ) as target:
        if isinstance(args, (Shell, Admin, Browser)):
            if require_review and (
                pending := approvals.require(
                    action,
                    root_version,
                    category=category,
                    session_key=session_key,
                    session_scoped=session_scoped,
                    session_exp=session_exp,
                )
            ):
                return pending

            def run():
                with workspace(
                    row,
                    data,
                    relative,
                    excluded,
                    file=False,
                    tiers=tiers,
                    allow_traverse=allow_traverse,
                ) as folder:
                    if isinstance(args, Shell):
                        if row["normal_cli_tier"] == "read_only":
                            return desktop.read_only_shell(folder, args.command)
                        return desktop.powershell(folder, args.command)
                    if isinstance(args, Admin):
                        read_only = row["admin_cli_tier"] == "read_only"
                        return desktop.elevate(
                            desktop.with_windows_modules(cmd_text) if read_only else cmd_text,
                            cwd=folder,
                            data_dir=data,
                            mode=uac_mode,
                        )
                    return desktop.browse(args.url, args.steps)

            return run
        if name == "create_directory":
            if target.exists():
                raise FileExistsError
            if require_review and (
                pending := approvals.require(
                    action,
                    root_version,
                    category=category,
                    session_key=session_key,
                    session_scoped=session_scoped,
                    session_exp=session_exp,
                )
            ):
                return pending
            target.mkdir()
            return {"status": "created"}
        if use_file:
            return file_operation(
                approvals,
                action,
                target,
                category=category,
                require_review=require_review,
                session_key=session_key,
                session_scoped=session_scoped,
                session_exp=session_exp,
                allow_read_keys=tiers.ssh_secrets in ("read", "read_write"),
                allow_write_keys=tiers.ssh_secrets == "read_write",
            )
        if version_cmd:
            if require_review and (
                pending := approvals.require(
                    action,
                    root_version,
                    category=category,
                    session_key=session_key,
                    session_scoped=session_scoped,
                    session_exp=session_exp,
                )
            ):
                return pending
            return UnlockedRead(lambda: command_result("ver"))
        prefix_parts = relative_parts(
            relative,
            excluded if tiers.full_pc else (excluded | {"appdata"}),
            tiers,
            allow_traverse=is_list_dir,
        )

        def run_scan():
            with workspace(
                row,
                data,
                relative,
                excluded,
                file=False,
                tiers=tiers,
                allow_traverse=is_list_dir,
            ) as scan_target:
                entries, limited = scan(
                    scan_target,
                    excluded,
                    recursive=not is_list_dir,
                    tiers=tiers,
                    data=data,
                    prefix_parts=prefix_parts,
                    allow_traverse=is_list_dir,
                )
                if (
                    is_list_dir
                    and prefix_parts
                    and effective_level(prefix_parts, tiers) == "none"
                    and has_standalone_sensitive_tier(tiers)
                    and not entries
                ):
                    raise PermissionError
                if is_list_dir:
                    return {
                        "entries": [{"name": p, "directory": d} for p, d in entries[:200]],
                        "truncated": limited or len(entries) > 200,
                    }
                files = [p for p, d in entries if not d]
                if name == "search_text":
                    return grep(scan_target, files, args.query, data, row, excluded, limited, tiers)
                if name == "search_files":
                    found = [p for p in files if args.query.casefold() in p.casefold()]
                    return {"matches": found[:200], "truncated": limited or len(found) > 200}
                extensions = Counter(Path(p).suffix.casefold() for p in files)
                return {
                    "files": len(files),
                    "extensions": dict(extensions.most_common(30)),
                    "truncated": limited or len(extensions) > 30,
                }

        return UnlockedRead(run_scan)

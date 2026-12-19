import os
import re
from collections import deque
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from uuid import NAMESPACE_URL, uuid5

import pywintypes
import win32api
import win32con as wc
import win32file as wf

TierLevel = Literal["none", "read", "read_write"]
LEVEL_RANK: dict[str, int] = {"none": 0, "read": 1, "read_write": 2}
RANK_LEVEL: dict[int, TierLevel] = {0: "none", 1: "read", 2: "read_write"}

MAX_FILE = 128 * 1024
FILE_READ_DATA = 0x0001
ALWAYS_BLOCKED = {
    "system volume information",
    "$recycle.bin",
    "localaibridge",
    "admin.dpapi",
    "admin-helper.dpapi",
    "bridge.sqlite3",
    "bridge.log",
    "bridge.log.tmp",
}
TIER_SYSTEM = {"windows", "program files", "program files (x86)", "programdata"}
TIER_SECRETS_NAMES = {
    ".ssh",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".gnupg",
    ".gcloud",
    ".config",
    ".git",
    ".hg",
    ".svn",
    ".npmrc",
    ".netrc",
    "_netrc",
    ".pypirc",
    ".gitconfig",
    ".codex",
    ".gemini",
    ".claude",
    ".local",
    "private",
    "credentials",
    "secrets",
    "ntuser.dat",
    "protect",
    "vault",
    "passwords",
    "wallet.dat",
}
TIER_BROWSER = {
    "microsoftedge",
    "chrome",
    "chromium",
    "edge",
    "firefox",
    "mozilla",
    "opera",
    "bravesoftware",
    "vivaldi",
    "user data",
    "local state",
    "login data",
    "cookies",
    "key4.db",
    "logins.json",
    "web data",
    "history",
}
TIER_SECRETS_RE = re.compile(
    r"\.env|credential|secret|password|private[-_ ]?key|api[-_ ]?key|access[-_ ]?token|"
    r"^id_(rsa|dsa|ecdsa|ed25519)|\.(pem|key|pfx|p12|ppk|kdbx|dpapi|jks|keystore)(\.|$)|"
    r"^(token|auth|service[-_]?account)\.json"
)
TIER_DB_RE = re.compile(r"\.sqlite3?($|-)|\.db$")
FILE_ERRORS = (OSError, ValueError, pywintypes.error)


@dataclass(frozen=True)
class AccessTiers:
    full_pc: bool = False
    workspaces: TierLevel = "read_write"
    user_files: TierLevel = "none"
    system: TierLevel = "none"
    ssh_secrets: TierLevel = "none"
    browser_data: TierLevel = "none"
    databases: TierLevel = "none"


_DEFAULT_TIERS = AccessTiers()


def guard_bridge_data(candidate: Path, data: Path) -> None:
    if candidate == data or candidate.is_relative_to(data):
        raise PermissionError


def effective_level(parts: list[str], tiers: AccessTiers) -> TierLevel:
    base = tiers.user_files if tiers.full_pc else tiers.workspaces
    matched: list[int] = []
    if not tiers.full_pc:
        matched.append(LEVEL_RANK[base])
    for part in parts:
        folded = part.casefold()
        if folded in TIER_SYSTEM:
            matched.append(LEVEL_RANK[tiers.system])
        if folded in TIER_SECRETS_NAMES or TIER_SECRETS_RE.search(folded):
            matched.append(LEVEL_RANK[tiers.ssh_secrets])
        if folded in TIER_BROWSER:
            matched.append(LEVEL_RANK[tiers.browser_data])
        if TIER_DB_RE.search(folded):
            matched.append(LEVEL_RANK[tiers.databases])
    if not matched:
        return base
    return RANK_LEVEL[min(matched)]


def check_name(
    name: str,
    excluded: set[str],
    tiers: AccessTiers = _DEFAULT_TIERS,
    *,
    write: bool = False,
    root_level_check: bool = True,
):
    folded = name.casefold()
    if (
        not name
        or name.endswith((" ", "."))
        or "~" in name
        or os.path.isreserved(name)
        or "/" in name
        or "\\" in name
        or ":" in name
        or not name.isprintable()
        or folded in ALWAYS_BLOCKED
        or folded in excluded
    ):
        raise PermissionError
    if not root_level_check:
        return
    required = 2 if write else 1
    if folded in TIER_SYSTEM and LEVEL_RANK[tiers.system] < required:
        raise PermissionError
    if (folded in TIER_SECRETS_NAMES or TIER_SECRETS_RE.search(folded)) and LEVEL_RANK[
        tiers.ssh_secrets
    ] < required:
        raise PermissionError
    if folded in TIER_BROWSER and LEVEL_RANK[tiers.browser_data] < required:
        raise PermissionError
    if TIER_DB_RE.search(folded) and LEVEL_RANK[tiers.databases] < required:
        raise PermissionError


def has_standalone_sensitive_tier(tiers: AccessTiers) -> bool:
    return (
        tiers.full_pc
        and tiers.user_files == "none"
        and any(lvl != "none" for lvl in (tiers.ssh_secrets, tiers.browser_data, tiers.databases))
    )


def has_any_standalone_tier(tiers: AccessTiers) -> bool:
    return has_standalone_sensitive_tier(tiers) or (
        tiers.full_pc and tiers.user_files == "none" and tiers.system != "none"
    )


def _is_hard_denied_name(name: str, tiers: AccessTiers) -> bool:
    folded = name.casefold()
    if folded in TIER_SYSTEM and tiers.system == "none":
        return True
    if (
        folded in TIER_SECRETS_NAMES or TIER_SECRETS_RE.search(folded)
    ) and tiers.ssh_secrets == "none":
        return True
    if folded in TIER_BROWSER and tiers.browser_data == "none":
        return True
    return bool(TIER_DB_RE.search(folded) and tiers.databases == "none")


def _leads_to_enabled_tier(
    folder: Path,
    rel_parts: list[str],
    extra: set[str],
    tiers: AccessTiers,
    data: Path | None = None,
    *,
    max_depth: int = 12,
    max_visits: int = 4000,
) -> bool:
    queue: deque[tuple[Path, list[str], int]] = deque([(folder, rel_parts, 0)])
    visits = 0
    while queue and visits < max_visits:
        current, cur_parts, depth = queue.popleft()
        try:
            with os.scandir(current) as children:
                for child in children:
                    if visits >= max_visits:
                        return False
                    visits += 1
                    try:
                        check_name(child.name, extra, tiers, root_level_check=False)
                        if _is_hard_denied_name(child.name, tiers):
                            continue
                        child_path = current / child.name
                        if data is not None and (
                            child_path == data or child_path.is_relative_to(data)
                        ):
                            continue
                        next_parts = [*cur_parts, child.name]
                        if effective_level(next_parts, tiers) != "none":
                            with ExitStack() as stack:
                                open_checked(stack, child_path)
                            return True
                        if depth >= max_depth:
                            continue
                        stat = child.stat(follow_symlinks=False)
                        if stat.st_file_attributes & wc.FILE_ATTRIBUTE_DIRECTORY and not (
                            stat.st_file_attributes & wc.FILE_ATTRIBUTE_REPARSE_POINT
                        ):
                            queue.append((child_path, next_parts, depth + 1))
                    except FILE_ERRORS:
                        continue
        except FILE_ERRORS:
            continue
    return False


def relative_parts(
    path: str,
    excluded: set[str],
    tiers: AccessTiers = _DEFAULT_TIERS,
    *,
    write: bool = False,
    allow_traverse: bool = False,
) -> list[str]:
    if path == ".":
        parts: list[str] = []
    else:
        parts = path.replace("\\", "/").split("/")
        if len(parts) > 32:
            raise PermissionError
        for name in parts:
            check_name(name, excluded, tiers, write=write, root_level_check=False)
    level = effective_level(parts, tiers)
    required = 2 if write else 1
    if LEVEL_RANK[level] < required:
        if (
            allow_traverse
            and not write
            and has_any_standalone_tier(tiers)
            and (
                not parts
                or (
                    has_standalone_sensitive_tier(tiers)
                    and not any(_is_hard_denied_name(p, tiers) for p in parts)
                )
            )
        ):
            return parts
        raise PermissionError
    return parts


def open_checked(
    stack: ExitStack, path: Path, access=FILE_READ_DATA, *, create=False, ancestor=False
):
    flags = wf.FILE_FLAG_OPEN_REPARSE_POINT | wc.FILE_FLAG_BACKUP_SEMANTICS
    handle = wf.CreateFile(
        str(path),
        access,
        wc.FILE_SHARE_READ | (wc.FILE_SHARE_WRITE if ancestor else 0),
        None,
        wc.CREATE_NEW if create else wc.OPEN_EXISTING,
        flags,
        None,
    )
    stack.callback(handle.Close)
    attrs, _, _, _, volume, high, low, links, index_hi, index_lo = wf.GetFileInformationByHandle(
        handle
    )
    directory = bool(attrs & wc.FILE_ATTRIBUTE_DIRECTORY)
    if attrs & wc.FILE_ATTRIBUTE_REPARSE_POINT or wf.GetFileType(handle) != wf.FILE_TYPE_DISK:
        raise PermissionError
    final = wf.GetFinalPathNameByHandle(handle, 0)
    if not final.startswith("\\\\?\\") or Path(final[4:]) != path:
        raise PermissionError
    if not directory and (links != 1 or high or low > MAX_FILE):
        raise PermissionError
    return handle, directory, f"{volume}:{index_hi}:{index_lo}"


def lock_directory(stack: ExitStack, path: Path, *, ancestor=False) -> str:
    _, directory, identity = open_checked(stack, path, ancestor=ancestor)
    if not directory:
        raise PermissionError
    return identity


def lock_root(stack: ExitStack, root: Path, data: Path) -> str:
    if (
        not root.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", root.drive)
        or not root.name
        or wf.GetDriveType(root.anchor) != wf.DRIVE_FIXED
        or root.is_relative_to(data)
        or data.is_relative_to(root)
        or Path.home().is_relative_to(root)
        or root.parent == Path(root.anchor) / "Users"
        or root == Path(root.anchor) / "Users"
    ):
        raise PermissionError
    parts = [part.casefold() for part in root.parts]
    if "appdata" in parts:
        index = parts.index("appdata")
        if parts[index + 1 : index + 3] != ["local", "temp"] or len(parts) <= index + 3:
            raise PermissionError
    current = Path(root.anchor)
    for part in root.parts[1:]:
        check_name(part, set())
        current /= part
        try:
            identity = lock_directory(stack, current, ancestor=current != root)
        except pywintypes.error as exc:
            if current == root or exc.winerror != 5:
                raise
            if current.lstat().st_file_attributes & wc.FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError from exc
    return identity


def lock_full_pc_drive(stack: ExitStack, root: Path, data: Path) -> str:
    if (
        not root.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", root.drive)
        or root != Path(root.anchor)
        or wf.GetDriveType(root.anchor) != wf.DRIVE_FIXED
        or root.is_relative_to(data)
    ):
        raise PermissionError
    return lock_directory(stack, root, ancestor=True)


def fixed_drives() -> list[tuple[str, str]]:
    raw = win32api.GetLogicalDriveStrings()
    result = []
    for item in raw.split("\x00"):
        if not item:
            continue
        if wf.GetDriveType(item) == wf.DRIVE_FIXED:
            drive = item.upper()
            wid = str(uuid5(NAMESPACE_URL, f"lab:full-pc:{drive}"))
            result.append((wid, drive))
    return result


@contextmanager
def workspace(
    row,
    data: Path,
    relative: str,
    excluded: set[str],
    *,
    file: bool,
    write: bool = False,
    tiers: AccessTiers = _DEFAULT_TIERS,
    allow_traverse: bool = False,
):
    extra_excluded = excluded if tiers.full_pc else (excluded | {"appdata"})
    parts = relative_parts(
        relative,
        extra_excluded,
        tiers,
        write=write,
        allow_traverse=allow_traverse and not file,
    )
    with ExitStack() as stack:
        here = Path(row["root"])
        if tiers.full_pc:
            lock_full_pc_drive(stack, here, data)
        elif lock_root(stack, here, data) != row["root_identity"]:
            raise PermissionError
        if file and not parts:
            raise PermissionError
        for part in parts[:-1] if file else parts:
            here /= part
            guard_bridge_data(here, data)
            lock_directory(stack, here)
        target = here / parts[-1] if file else here
        guard_bridge_data(target, data)
        yield target


def valid_content(raw: bytes, *, allow_private_keys: bool = False) -> str:
    if len(raw) > MAX_FILE or b"\0" in raw:
        raise PermissionError
    if not allow_private_keys and re.search(rb"-----BEGIN [^-]*PRIVATE KEY-----", raw):
        raise PermissionError
    return raw.decode("utf-8")


def read_checked(handle, *, allow_private_keys: bool = False) -> bytes:
    size = wf.GetFileSize(handle)
    if size > MAX_FILE:
        raise PermissionError
    raw = wf.ReadFile(handle, size)[1] if size else b""
    if len(raw) != size:
        raise PermissionError
    valid_content(raw, allow_private_keys=allow_private_keys)
    return raw


def write_checked(handle, raw: bytes):
    wf.SetFilePointer(handle, 0, wc.FILE_BEGIN)
    if raw and wf.WriteFile(handle, raw)[1] != len(raw):
        raise OSError
    wf.SetEndOfFile(handle)


def scan(
    root: Path,
    excluded: set[str],
    *,
    recursive: bool,
    tiers: AccessTiers = _DEFAULT_TIERS,
    data: Path | None = None,
    prefix_parts: list[str] | None = None,
    allow_traverse: bool = False,
):
    remaining = 2000
    entries = []
    extra = excluded if tiers.full_pc else (excluded | {"appdata"})
    base_parts = list(prefix_parts or ())
    traverse_sensitive = allow_traverse and has_standalone_sensitive_tier(tiers)

    def visit(folder: Path, depth: int, rel_parts: list[str]):
        nonlocal remaining
        with os.scandir(folder) as children:
            for child in children:
                if not remaining:
                    break
                remaining -= 1
                try:
                    next_parts = [*rel_parts, child.name]
                    check_name(child.name, extra, tiers, root_level_check=False)
                    path = folder / child.name
                    if data is not None:
                        guard_bridge_data(path, data)
                    matched = effective_level(next_parts, tiers) != "none"
                    if not matched:
                        if not traverse_sensitive or _is_hard_denied_name(child.name, tiers):
                            continue
                        stat = child.stat(follow_symlinks=False)
                        if not (stat.st_file_attributes & wc.FILE_ATTRIBUTE_DIRECTORY) or (
                            stat.st_file_attributes & wc.FILE_ATTRIBUTE_REPARSE_POINT
                        ):
                            continue
                        if not _leads_to_enabled_tier(path, next_parts, extra, tiers, data):
                            continue
                    with ExitStack() as stack:
                        _, directory, _ = open_checked(stack, path)
                        if matched or directory:
                            entries.append((path.relative_to(root).as_posix(), directory))
                        if recursive and directory and depth < 16:
                            visit(path, depth + 1, next_parts)
                except FILE_ERRORS:
                    continue

    visit(root, 0, base_parts)
    return entries, remaining == 0

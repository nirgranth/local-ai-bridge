import json
import re
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BYTES_PER_MB = 1024 * 1024
MAX_STR_LEN = 2000
# Enough to diagnose a rejected request without letting a stranger choose how much is written.
UNTRUSTED_STR_LEN = 200
BROWSER_ACTIONS = ("click", "fill", "wait")
# A key without its END marker is still a key: everything after BEGIN is dropped.
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [^-]{0,40}PRIVATE KEY[^-]{0,20}-----"
    r"(?:.*?-----END [^-]{0,40}PRIVATE KEY[^-]{0,20}-----|.*)",
    re.DOTALL,
)
# Text that starts inside a key, such as one half of an edit.
PRIVATE_KEY_TAIL_RE = re.compile(r"\A.*?-----END [^-]{0,40}PRIVATE KEY[^-]{0,20}-----", re.DOTALL)
URL_PASSWORD_RE = re.compile(r"(://[^\s/:@]{0,200}:)[^\s/@]+(?=@)")
NAMED_SECRET_RE = re.compile(
    r"""(?ix)
    ( (?: (?:password|passwd|secret|token|api[_-]?key) [\w-]{0,40}
        | [?&]code ) ["']? \s* [:=] \s*
      | (?<![\w-]) - [\w-]{0,40} (?:password|passwd|secret|token|api[_-]?key) \s+ )
    # A quoted value runs past escaped and doubled quotes, and to the line end if never closed.
    ( "(?: \\. | "" | [^"\r\n] )*+ "? | '(?: \\. | \'\' | [^'\r\n] )*+ '? | [^\s"'&;,]+ )
    """
)
# Redaction reads this many times the length that is kept, however long the text is.
REDACTION_WINDOW = 10
# Put where text was cut, so a password or token that continued past the cut is still recognised.
CUT_MARK = "AAAAAAAA@"
LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")
BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
BASIC_RE = re.compile(r"(?i)\b(basic\s+)[A-Za-z0-9+/=]{8,}")
SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])(?:secret|token|password|passwd|cookie|authorization|auth[_-]?token|"
    r"authtoken|admin[_-]?token|client[_-]?secret|refresh[_-]?token|access[_-]?token|"
    r"code[_-]?verifier|pairing[_-]?code|pair|api[_-]?key|set[_-]?cookie)(?:$|[_-])",
    re.IGNORECASE,
)


def redact_text(text: str, limit: int = MAX_STR_LEN) -> str:
    """Remove secrets, then shorten. Shortening first could cut off what identifies a secret."""
    cleaned = text
    if "PRIVATE KEY" in text:
        # Only the marker at its far end may show that this is a key, so read all of it.
        cleaned = PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", cleaned)
        cleaned = PRIVATE_KEY_TAIL_RE.sub("[REDACTED PRIVATE KEY]", cleaned)
    window = limit * REDACTION_WINDOW
    cut = len(cleaned) > window
    if cut:
        cleaned = cleaned[:window] + CUT_MARK
    cleaned = URL_PASSWORD_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = BASIC_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = NAMED_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    if cut:
        cleaned = cleaned.removesuffix(CUT_MARK)
    if cut or len(cleaned) > limit:
        return f"{cleaned[:limit]}... ({len(text)} chars)"
    return cleaned


def summarize_browser_steps(steps: object) -> object:
    """Keep what each step does, but only the length of the text it types."""
    if not isinstance(steps, list):
        return f"<{type(steps).__name__}>"
    summary = []
    for step in steps:
        if not isinstance(step, dict):
            summary.append(f"<{type(step).__name__}>")
            continue
        action = step.get("action")
        kept = {"action": action if action in BROWSER_ACTIONS else "invalid"}
        if "selector" in step:
            kept["selector"] = step["selector"]
        if "text" in step:
            kept["text_chars"] = len(str(step["text"]))
        summary.append(kept)
    return summary


def _sanitize(value: Any, *, key: str = "", depth: int = 0, limit: int = MAX_STR_LEN) -> Any:
    if key and SENSITIVE_KEY_RE.search(key):
        return "[REDACTED]"
    if depth > 4:
        return "[truncated]"
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return redact_text(value, limit)
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        items = list(value.items())[:40]
        return {
            redact_text(str(k), 200): _sanitize(v, key=str(k), depth=depth + 1, limit=limit)
            for k, v in items
        }
    if isinstance(value, list | tuple | set):
        seq = list(value)[:50]
        return [_sanitize(item, depth=depth + 1, limit=limit) for item in seq]
    return redact_text(str(value), min(limit, 500))


def describe_auth_header(headers) -> str:
    values = headers.getlist("authorization")
    if not values:
        return "missing"
    if len(values) > 1:
        return f"multiple ({len(values)})"
    scheme, _, rest = values[0].partition(" ")
    if not scheme:
        return "empty"
    if not rest:
        return f"{scheme.lower()} (empty value)"
    return f"{scheme.lower()} (present, len={len(rest)})"


def client_ip_from_scope(scope: dict) -> str | None:
    client = scope.get("client")
    if isinstance(client, list | tuple) and client:
        return str(client[0])
    return None


def _parse_entry(line: str) -> dict[str, Any]:
    try:
        item = json.loads(line)
        if isinstance(item, dict):
            return item
    except ValueError:
        pass
    return {
        "ts": "",
        "level": "info",
        "category": "raw",
        "event": "raw",
        "outcome": "ok",
        "message": line,
    }


class ActivityLog:
    def __init__(self, path: Path, max_bytes: int = 0):
        self.path = path
        self.max_bytes = max(0, int(max_bytes))
        self.last_error: str | None = None
        self.lock = threading.Lock()

    def _trim_unlocked(self) -> None:
        if self.max_bytes <= 0:
            return
        try:
            if not self.path.is_file():
                return
            size = self.path.stat().st_size
            if size <= self.max_bytes:
                return
            keep = max(1, self.max_bytes // 2)
            start_offset = max(0, size - keep)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            with self.path.open("rb") as handle:
                handle.seek(start_offset)
                found_nl = False
                with tmp.open("wb") as out:
                    while chunk := handle.read(65536):
                        if not found_nl:
                            nl = chunk.find(b"\n")
                            if nl == -1:
                                continue
                            found_nl = True
                            chunk = chunk[nl + 1 :]
                        if chunk:
                            out.write(chunk)
            tmp.replace(self.path)
            self.last_error = None
        except OSError as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"

    def settings(self) -> dict[str, Any]:
        with self.lock:
            size = 0
            try:
                if self.path.is_file():
                    size = self.path.stat().st_size
            except OSError:
                size = 0
            max_bytes = self.max_bytes
            write_error = self.last_error
        return {
            "path": str(self.path),
            "size_bytes": size,
            "max_bytes": max_bytes,
            "max_mb": max_bytes // BYTES_PER_MB,
            "write_error": write_error,
        }

    def set_max_bytes(self, max_bytes: int) -> dict[str, Any]:
        limit = max(0, int(max_bytes))
        with self.lock:
            self.max_bytes = limit
            if self.max_bytes > 0:
                self._trim_unlocked()
        return self.settings()

    def write(
        self,
        *,
        level: str = "info",
        category: str,
        event: str,
        outcome: str = "ok",
        message: str = "",
        actor: str | None = None,
        surface: str | None = None,
        target: str | None = None,
        details: dict[str, Any] | None = None,
        text_limit: int = MAX_STR_LEN,
    ) -> None:
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "level": level,
            "category": category,
            "event": event,
            "outcome": outcome,
        }
        if actor:
            entry["actor"] = redact_text(actor, min(text_limit, 500))
        if surface:
            entry["surface"] = surface
        if target:
            entry["target"] = redact_text(target, min(text_limit, 500))
        if message:
            entry["message"] = redact_text(message, min(text_limit, 1000))
        if details:
            entry["details"] = _sanitize(details, limit=text_limit)
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        # Clients can send half a UTF-16 pair, which UTF-8 cannot hold. Store it as visible text.
        line = LONE_SURROGATE_RE.sub(lambda found: f"\\\\u{ord(found[0]):04x}", line)
        encoded = line.encode("utf-8")
        with self.lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("ab") as handle:
                    handle.write(encoded)
                self.last_error = None
                if self.max_bytes > 0 and self.path.stat().st_size > self.max_bytes:
                    self._trim_unlocked()
            except OSError as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"

    def read(
        self,
        *,
        limit: int = 300,
        offset: int = 0,
        category: str | None = None,
        level: str | None = None,
        outcome: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(limit, 2000))
        safe_offset = max(0, offset)
        needle = search.strip().casefold() if search and search.strip() else None
        matched: deque[dict[str, Any]] = deque(maxlen=safe_offset + safe_limit)
        total_lines = 0
        filtered_total = 0
        has_filters = bool(category or level or outcome or needle)
        raw_kept: deque[bytes] = deque(maxlen=safe_offset + safe_limit)
        with self.lock:
            max_bytes = self.max_bytes
            write_error = self.last_error
            if not self.path.is_file():
                return {
                    "path": str(self.path),
                    "size_bytes": 0,
                    "max_bytes": max_bytes,
                    "max_mb": max_bytes // BYTES_PER_MB,
                    "write_error": write_error,
                    "total_lines": 0,
                    "filtered_total": 0,
                    "entries": [],
                }
            try:
                size = self.path.stat().st_size
                with self.path.open("rb") as handle:
                    for raw_line in handle:
                        if not raw_line.strip():
                            continue
                        total_lines += 1
                        if not has_filters:
                            raw_kept.append(raw_line)
                            continue
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        item = _parse_entry(line)
                        if category and item.get("category") != category:
                            continue
                        if level and item.get("level") != level:
                            continue
                        if outcome and item.get("outcome") != outcome:
                            continue
                        if needle and needle not in json.dumps(item, ensure_ascii=False).casefold():
                            continue
                        filtered_total += 1
                        matched.append(item)
            except OSError as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                return {
                    "path": str(self.path),
                    "size_bytes": 0,
                    "max_bytes": max_bytes,
                    "max_mb": max_bytes // BYTES_PER_MB,
                    "write_error": self.last_error,
                    "total_lines": 0,
                    "filtered_total": 0,
                    "entries": [],
                }
        if not has_filters:
            filtered_total = total_lines
            for raw_line in raw_kept:
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                matched.append(_parse_entry(line))
        entries = list(reversed(matched))[safe_offset : safe_offset + safe_limit]
        return {
            "path": str(self.path),
            "size_bytes": size,
            "max_bytes": max_bytes,
            "max_mb": max_bytes // BYTES_PER_MB,
            "write_error": write_error,
            "total_lines": total_lines,
            "filtered_total": filtered_total,
            "entries": entries,
        }

    def clear(self) -> dict[str, Any]:
        with self.lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text("", encoding="utf-8")
                self.last_error = None
            except OSError as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
            try:
                size = self.path.stat().st_size if self.path.is_file() else 0
            except OSError:
                size = 0
            max_bytes = self.max_bytes
            write_error = self.last_error
        return {
            "path": str(self.path),
            "size_bytes": size,
            "max_bytes": max_bytes,
            "max_mb": max_bytes // BYTES_PER_MB,
            "write_error": write_error,
            "total_lines": 0,
            "filtered_total": 0,
            "entries": [],
        }

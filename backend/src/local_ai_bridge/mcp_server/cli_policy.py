import re
from typing import Any, Literal

from .git_read import read_only_git_arguments

# Guards against common accidents, not a security boundary: PowerShell has many other ways to
# spell the same action. This is the only copy; the dashboard asks the service for it.
DEFAULT_CLI_RULES = [
    {
        "effect": "deny",
        "target": "both",
        "match_type": "regex",
        "pattern": (
            r"(?i)\b(format-volume|clear-disk|initialize-disk|"
            r"diskpart|cipher\s+/w|bcdedit|vssadmin\s+delete)\b"
        ),
    },
    {
        "effect": "deny",
        "target": "both",
        "match_type": "regex",
        "pattern": (
            # rm -rf and -fr, cmd switches, then every Remove-Item alias with -r, -rec, -Recurse...
            # ^(?>.*?name\s) stops at the first name on a line, so repeating it stays fast.
            r"(?im)(\brm\s+-(?=[a-z]*r)(?=[a-z]*f)[a-z]*(?<=[rf])|"
            r"^(?>.*?\b(del|erase)\s)(.*\s)?/[sqf]|"
            r"^(?>.*?\b(rd|rmdir)\s)(.*\s)?/s|"
            r"^(?>.*?\bremove-item\s).*-recurse|"
            r"^(?>.*?\b(remove-item|rm|ri|del|erase|rd|rmdir)\s)(.*\s)?"
            r"[-\u2013\u2014\u2015]r[a-z]*)\b"
        ),
    },
    {
        "effect": "deny",
        "target": "both",
        "match_type": "regex",
        "pattern": r"(?i)\b(shutdown|restart-computer|stop-computer|reg\s+delete)\b",
    },
]
READ_ONLY_CMDS = {
    "get-childitem",
    "dir",
    "ls",
    "get-content",
    "cat",
    "type",
    "get-item",
    "get-itemproperty",
    "get-location",
    "pwd",
    "get-process",
    "ps",
    "get-service",
    "test-path",
    "resolve-path",
    "get-date",
    "get-computerinfo",
    "get-host",
    "write-output",
    "echo",
    "get-command",
    "get-volume",
    "get-disk",
    "get-netipaddress",
    "get-netadapter",
    "get-uptime",
    "ver",
    "where.exe",
}
READ_ONLY_PROGRAMS = {"systeminfo", "whoami", "hostname", "findstr"}
CIM_READ_ONLY_CMDS = {"get-volume", "get-disk", "get-netipaddress", "get-netadapter"}
BLOCKED_METACHARS = ("\n", "\r", "\0", ";", "|", "&", "`", "$", ">", "<", "(", ")", "{", "}")
BLOCKED_PS_FLAGS = {"-command", "-c", "-encodedcommand", "-enc", "-executionpolicy"}
BLOCKED_PS_PROVIDERS = (
    "cert:",
    "certificate::",
    "hklm:",
    "hkcu:",
    "hkcr:",
    "hku:",
    "hkcc:",
    "registry::",
    "filesystem::",
    "environment::",
    "wsman:",
    "function:",
    "variable:",
    "alias:",
)
_PS_PARAM_PREFIX_RE = re.compile(r"^[-\u2013\u2014\u2015][a-z0-9_-]*:")
_UNICODE_DASH_TRANS = str.maketrans("\u2013\u2014\u2015", "---")


def _parse_repeat_max(pattern: str, pos: int) -> tuple[bool, int] | None:
    """If pattern[pos:] starts with a repeating quantifier, return (repeats_gt_1, end_pos)."""
    if pos >= len(pattern):
        return None
    ch = pattern[pos]
    if ch in ("+", "*"):
        return True, pos + 1
    if ch == "?":
        return False, pos + 1
    if ch == "{":
        match = re.match(r"\{(?:(\d+)(?:,(\d*))?|,(\d*))\}", pattern[pos:])
        if not match:
            return None
        low, high, only_high = match.group(1), match.group(2), match.group(3)
        if only_high is not None:
            repeats = True if only_high == "" else int(only_high) > 1
        elif high is None:
            repeats = int(low) > 1
        elif high == "":
            repeats = True
        else:
            repeats = int(high) > 1
        return repeats, pos + match.end()
    return None


def _has_unsafe_quantifier(pattern: str) -> bool:
    # Track [has_inner_quantifier, has_alternation, has_backref, is_isolated, wildcard_unbounded]
    stack: list[list[Any]] = [[False, False, False, False, 0]]
    prev_quant_atom: str | None = None
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            atom = pattern[i : i + 2]
            if len(atom) == 2 and atom[1].isdigit() and atom[1] != "0":
                stack[-1][2] = True
            i += 2
            q = _parse_repeat_max(pattern, i)
            if q is not None:
                repeats_gt_1, end_pos = q
                if (
                    repeats_gt_1
                    and prev_quant_atom is not None
                    and (prev_quant_atom == atom or prev_quant_atom == ".")
                ):
                    return True
                prev_quant_atom = atom if repeats_gt_1 else None
                stack[-1][0] = True
                i = end_pos
                if i < n and pattern[i] in ("?", "+"):
                    i += 1
            else:
                prev_quant_atom = None
            continue
        if ch == "[":
            start = i
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                if pattern[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                i += 1
            atom = pattern[start:i]
            q = _parse_repeat_max(pattern, i)
            if q is not None:
                repeats_gt_1, end_pos = q
                if (
                    repeats_gt_1
                    and prev_quant_atom is not None
                    and (prev_quant_atom == atom or prev_quant_atom == ".")
                ):
                    return True
                prev_quant_atom = atom if repeats_gt_1 else None
                stack[-1][0] = True
                i = end_pos
                if i < n and pattern[i] in ("?", "+"):
                    i += 1
            else:
                prev_quant_atom = None
            continue
        if ch == "(":
            prev_quant_atom = None
            isolated = False
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i] == "#":
                    # Reject inline comments (?#...) that can hide brackets or quantifiers.
                    return True
                if i < n and pattern[i] == "P":
                    i += 1
                    if i < n and pattern[i] == "=":
                        stack.append([False, False, True, False, 0])
                        end = pattern.find(")", i + 1)
                        if end != -1:
                            i = end
                            continue
                    elif i < n and pattern[i] == "<":
                        stack.append([False, False, False, False, 0])
                        end = pattern.find(">", i + 1)
                        if end != -1:
                            i = end + 1
                            continue
                    else:
                        stack.append([False, False, False, False, 0])
                elif i < n and pattern[i] == "<" and i + 1 < n and pattern[i + 1] in ("=", "!"):
                    isolated = True
                    stack.append([False, False, False, isolated, 0])
                    i += 2
                    continue
                elif i < n and pattern[i] in (":", "=", "!", ">"):
                    isolated = pattern[i] in ("=", "!", ">")
                    stack.append([False, False, False, isolated, 0])
                    i += 1
                    continue
                else:
                    # Inline flags such as (?i) or (?imsx-u:...)
                    stack.append([False, False, False, False, 0])
                    negated = False
                    while i < n and pattern[i] in "aiLmsux-":
                        if pattern[i] == "-":
                            negated = True
                        elif pattern[i] == "x" and not negated:
                            # Reject verbose mode (?x)/(?x:...) that ignores spaces/# comments.
                            return True
                        i += 1
                    if i < n and pattern[i] == ":":
                        i += 1
            else:
                stack.append([False, False, False, False, 0])
            continue
        if ch == ")":
            if len(stack) > 1:
                child = stack.pop()
                q = _parse_repeat_max(pattern, i + 1)
                if q is not None:
                    repeats_gt_1, end_pos = q
                    if repeats_gt_1 and (child[0] or child[1] or child[2]):
                        return True
                    prev_quant_atom = "()" if repeats_gt_1 else None
                    stack[-1][0] |= child[0] or True
                    i = end_pos
                    if i < n and pattern[i] in ("?", "+"):
                        i += 1
                else:
                    prev_quant_atom = None
                    stack[-1][0] |= child[0]
                    i += 1
                stack[-1][1] |= child[1]
                stack[-1][2] |= child[2]
                if not child[3]:
                    stack[-1][4] += child[4]
                    if not stack[-1][3] and stack[-1][4] >= 3:
                        return True
                continue
            prev_quant_atom = None
            i += 1
            continue
        if ch == "|":
            stack[-1][1] = True
            stack[-1][4] = 0
            prev_quant_atom = None
            i += 1
            continue
        atom = ch
        i += 1
        q = _parse_repeat_max(pattern, i)
        if q is not None:
            repeats_gt_1, end_pos = q
            if (
                repeats_gt_1
                and prev_quant_atom is not None
                and (prev_quant_atom == atom or prev_quant_atom == "." or atom == ".")
            ):
                return True
            if repeats_gt_1 and atom == "." and not stack[-1][3]:
                stack[-1][4] += 1
                if stack[-1][4] >= 3:
                    return True
            prev_quant_atom = atom if repeats_gt_1 else None
            stack[-1][0] = True
            i = end_pos
            if i < n and pattern[i] in ("?", "+"):
                i += 1
        else:
            prev_quant_atom = None
    return False


def validate_regex(pattern: str) -> re.Pattern[str]:
    if len(pattern) > 512 or _has_unsafe_quantifier(pattern):
        raise ValueError("Invalid or unsafe regular expression")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression: {exc}") from None
    if compiled.flags & re.VERBOSE:
        raise ValueError("Invalid or unsafe regular expression")
    return compiled


_SMART_SINGLE_QUOTES = "\u2018\u2019\u201a\u201b"
_SMART_DOUBLE_QUOTES = "\u201c\u201d\u201e"
_SMART_QUOTE_TRANS = str.maketrans(
    _SMART_SINGLE_QUOTES + _SMART_DOUBLE_QUOTES,
    "'" * len(_SMART_SINGLE_QUOTES) + '"' * len(_SMART_DOUBLE_QUOTES),
)


def _normalize_quotes(text: str) -> str:
    return text.translate(_SMART_QUOTE_TRANS)


def _normalize_token(token: str) -> str:
    return _normalize_quotes(token).replace('"', "").replace("'", "").casefold()


def _tokenize_powershell(text: str) -> list[str]:
    """Split on unquoted whitespace, keeping adjacent quoted segments concatenated."""
    tokens: list[str] = []
    buf: list[str] = []
    in_token = False
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == quote:
                if i + 1 < n and text[i + 1] == quote:
                    # PowerShell doubled-quote escape inside a quoted segment.
                    buf.append(ch)
                    i += 2
                    continue
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch.isspace():
            if in_token:
                tokens.append("".join(buf))
                buf.clear()
                in_token = False
            i += 1
            continue
        in_token = True
        if ch in ("'", '"'):
            quote = ch
        else:
            buf.append(ch)
        i += 1
    if quote is not None:
        raise ValueError("Unclosed quote")
    if in_token:
        tokens.append("".join(buf))
    return tokens


def has_shell_syntax(command: str) -> bool:
    """True when text could hold more than one plain statement."""
    return any(ch in command for ch in BLOCKED_METACHARS)


def _read_only_tokens(command: str) -> list[str]:
    """Split one plain statement, or return nothing when it is not one."""
    text = command.strip()
    if has_shell_syntax(text) or not text.replace("\t", " ").isprintable():
        return []
    try:
        tokens = _tokenize_powershell(_normalize_quotes(text))
    except ValueError:
        return []
    # Windows PowerShell does not escape a quote inside an argument, so a program would see
    # the rest of that argument as further options.
    return [] if any('"' in token for token in tokens) else tokens


def read_only_git(command: str) -> list[str] | None:
    """Return the git arguments for a read-only git command, or None for anything else."""
    tokens = _read_only_tokens(command)
    if not tokens or tokens[0].casefold() not in ("git", "git.exe"):
        return None
    return read_only_git_arguments(tokens[1:])


def _has_unsafe_read_only_target(token: str) -> bool:
    # Strip optional -Param: prefix and split comma-separated PowerShell path arrays.
    stripped = _PS_PARAM_PREFIX_RE.sub("", token)
    for part in stripped.split(","):
        item = part.strip()
        if not item:
            continue
        normalized = item.replace("/", "\\")
        if "\\\\" in normalized or "://" in item:
            return True
        if normalized.startswith(BLOCKED_PS_PROVIDERS) or any(
            f"::{p}" in normalized or f"\\{p}" in normalized for p in BLOCKED_PS_PROVIDERS
        ):
            return True
    return False


def _is_blocked_ps_flag(token: str, *, head: str = "") -> bool:
    flag = token.translate(_UNICODE_DASH_TRANS).split(":", 1)[0]
    if flag in BLOCKED_PS_FLAGS:
        return True
    # Block -ComputerName (-co* / -cn), -CimSession (-ci*), and its -Session alias (-se* / -s).
    if (
        (flag.startswith("-co") and "-computername".startswith(flag))
        or (flag.startswith("-ci") and "-cimsession".startswith(flag))
        or (flag.startswith("-se") and "-session".startswith(flag))
        or flag == "-cn"
    ):
        return True
    return head in CIM_READ_ONLY_CMDS and flag == "-s"


def is_read_only_command(command: str) -> bool:
    tokens = _read_only_tokens(command)
    if not tokens:
        return False
    if tokens[0].casefold() in ("git", "git.exe"):
        return read_only_git(command) is not None
    lowered = [_normalize_token(tok) for tok in tokens]
    if any(_is_blocked_ps_flag(tok, head=lowered[0]) for tok in lowered[1:]):
        return False
    if any(_has_unsafe_read_only_target(tok) for tok in lowered[1:]):
        return False
    if lowered[0] in READ_ONLY_CMDS:
        return True
    head = lowered[0].removesuffix(".exe")
    if head == "systeminfo":
        # Reject /s, -s, /u, /p etc. that connect to remote hosts; allow local output flags only.
        i = 1
        while i < len(lowered):
            arg = lowered[i].translate(_UNICODE_DASH_TRANS)
            if arg in ("/fo", "-fo"):
                if i + 1 >= len(lowered) or lowered[i + 1] not in ("table", "list", "csv"):
                    return False
                i += 2
            elif arg in ("/nh", "-nh"):
                i += 1
            else:
                return False
        return True
    if head in READ_ONLY_PROGRAMS:
        return True
    if head == "ipconfig":
        return len(lowered) == 1 or (len(lowered) == 2 and lowered[1] in ("/all", "/displaydns"))
    if head == "sfc":
        return lowered[1:] == ["/verifyonly"]
    if head == "dism":
        return lowered[1:] in (
            ["/online", "/cleanup-image", "/checkhealth"],
            ["/online", "/cleanup-image", "/scanhealth"],
        )
    return False


def matches_rule(command: str, match_type: str, pattern: str) -> bool:
    text = command.strip()
    if match_type == "exact":
        return text.casefold() == pattern.casefold()
    if match_type == "starts_with":
        return text.casefold().startswith(pattern.casefold())
    if match_type == "ends_with":
        return text.casefold().endswith(pattern.casefold())
    if match_type == "regex":
        return bool(validate_regex(pattern).search(text))
    return False


def evaluate_cli_rules(command: str, target: Literal["normal", "admin"], rules: list[dict]) -> bool:
    applicable = [r for r in rules if r["target"] in (target, "both")]
    allowed = False
    for rule in applicable:
        try:
            matched = matches_rule(command, rule["match_type"], rule["pattern"])
        except ValueError:
            if rule["effect"] == "deny":
                return False
            continue
        if matched and rule["effect"] == "deny":
            return False
        # A pattern describes one statement. Only an exact rule shows its author every statement.
        if matched and (rule["match_type"] == "exact" or not has_shell_syntax(command.strip())):
            allowed = True
    return allowed


def _has_deny_match(command: str, target: Literal["normal", "admin"], rules: list[dict]) -> bool:
    for rule in rules:
        if rule["effect"] != "deny" or rule["target"] not in (target, "both"):
            continue
        try:
            if matches_rule(command, rule["match_type"], rule["pattern"]):
                return True
        except ValueError:
            return True
    return False


def allow_cli_command(
    tier: str, command: str, target: Literal["normal", "admin"], rules: list[dict]
) -> bool:
    if tier == "none":
        return False
    if tier == "scoped":
        return evaluate_cli_rules(command, target, rules)
    if _has_deny_match(command, target, rules):
        return False
    if tier == "read_only":
        # Looking at a repository never needs elevation.
        if target == "admin" and read_only_git(command) is not None:
            return False
        return is_read_only_command(command)
    return tier == "full"

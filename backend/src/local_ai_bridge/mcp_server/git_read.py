"""Git for the read_only CLI tier: fixed subcommands, run without a shell.

A repository's own files can name programs for git to run and options that write files. So this
module starts git from an argument list, accepts only the options listed here, and overrides the
settings that start programs. Commands that compare work-tree files (`git status`, plain
`git diff`, `git ls-files -m`) are left out: git passes those files through the repository's
`filter.*.clean` programs, and no git option turns that off.
"""

import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path

from .admin_helper import SYSTEM, clean_env, run_process

MIN_VERSION = (2, 45)  # First release that honours GIT_NO_LAZY_FETCH.
MISSING_PROGRAM = (SYSTEM / "lab-disabled-program.exe").as_posix()

DIFF_FORMATS = {
    "-p",
    "-u",
    "--patch",
    "--stat",
    "--shortstat",
    "--numstat",
    "--summary",
    "--name-only",
    "--name-status",
    "--raw",
}
DIFF_FLAGS = DIFF_FORMATS | {
    "-M",
    "-C",
    "-R",
    "-b",
    "-w",
    "--find-renames",
    "--no-renames",
    "--full-index",
    "--ignore-all-space",
    "--ignore-space-change",
    "--ignore-blank-lines",
    "--minimal",
    "--patience",
    "--histogram",
    "--word-diff",
    "--no-color",
}
DIFF_VALUES = ("--unified=", "--diff-filter=", "--word-diff=", "--stat=", "--abbrev=", "-S", "-G")
LOG_FLAGS = DIFF_FLAGS | {
    "-n",
    "-s",
    "-i",
    "-E",
    "-F",
    "--no-patch",
    "--oneline",
    "--graph",
    "--decorate",
    "--no-decorate",
    "--all",
    "--branches",
    "--tags",
    "--remotes",
    "--abbrev-commit",
    "--first-parent",
    "--follow",
    "--full-history",
    "--merges",
    "--no-merges",
    "--reverse",
    "--date-order",
    "--topo-order",
    "--author-date-order",
    "--regexp-ignore-case",
}
LOG_VALUES = (
    *DIFF_VALUES,
    "--max-count=",
    "--skip=",
    "--since=",
    "--after=",
    "--until=",
    "--before=",
    "--author=",
    "--committer=",
    "--grep=",
    "--format=",
    "--pretty=",
    "--date=",
    "--decorate=",
)
# Subcommand -> options accepted exactly, options accepted with a value, and whether it takes
# revisions or paths. Every option is checked, wherever it stands.
SUBCOMMANDS: dict[str, tuple[set[str], tuple[str, ...], bool]] = {
    "log": (LOG_FLAGS, LOG_VALUES, True),
    "show": (LOG_FLAGS, LOG_VALUES, True),
    "diff": (DIFF_FLAGS | {"--cached", "--staged"}, DIFF_VALUES, True),
    "branch": (
        {"-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "--list", "--show-current"},
        (),
        False,
    ),
    "tag": ({"-l", "--list"}, (), False),
    "remote": ({"-v", "--verbose"}, (), False),
    "describe": ({"--all", "--tags", "--always", "--long"}, ("--abbrev=", "--match="), True),
    "ls-files": (
        {
            "-c",
            "--cached",
            "-d",
            "--deleted",
            "-o",
            "--others",
            "-s",
            "--stage",
            "-i",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "--full-name",
        },
        (),
        True,
    ),
    "rev-parse": (
        {
            "--verify",
            "--short",
            "--abbrev-ref",
            "--symbolic-full-name",
            "--show-toplevel",
            "--show-prefix",
            "--git-dir",
            "--is-inside-work-tree",
            "--is-bare-repository",
        },
        ("--short=",),
        True,
    ),
}
COUNT_OPTION = re.compile(r"-(?:n|U)?\d+")
REVISION = re.compile(r"[\w./@~^+-]+")


def _is_allowed_option(token: str, flags: set[str], values: tuple[str, ...]) -> bool:
    return token in flags or token.startswith(values) or bool(COUNT_OPTION.fullmatch(token))


def _diff_arguments(args: list[str]) -> list[str] | None:
    """Turn a `git diff` request into the plumbing command that never opens work-tree files."""
    paths: list[str] = []
    if "--" in args:
        split = args.index("--")
        args, paths = args[:split], args[split + 1 :]
    cached = "--cached" in args or "--staged" in args
    options = [a for a in args if a.startswith("-") and a not in ("--cached", "--staged")]
    revisions = [a for a in args if not a.startswith("-")]
    if not all(REVISION.fullmatch(r) for r in revisions):
        return None
    if not any(o in DIFF_FORMATS or o.startswith("--stat=") for o in options):
        options.append("-p")

    if cached:
        if len(revisions) > 1 or any(".." in r for r in revisions):
            return None
        return ["diff-index", "--cached", *options, *(revisions or ["HEAD"]), "--", *paths]
    if len(revisions) == 1 and ".." in revisions[0]:
        separator = "..." if "..." in revisions[0] else ".."
        left, right = revisions[0].split(separator, 1)
        revisions = [left or "HEAD", right or "HEAD"]
        if separator == "...":
            options.append("--merge-base")
    if len(revisions) != 2 or any(".." in r for r in revisions):
        return None
    return ["diff-tree", "-r", *options, *revisions, "--", *paths]


def read_only_git_arguments(tokens: list[str]) -> list[str] | None:
    """Return the arguments to run for `git <tokens>`, or None when the request is refused."""
    if not tokens or tokens[0] not in SUBCOMMANDS:
        return None
    name, args = tokens[0], tokens[1:]
    flags, values, takes_operands = SUBCOMMANDS[name]
    for token in args:
        if token == "--" or not token.startswith("-"):
            if not token or not takes_operands:
                return None
        elif not _is_allowed_option(token, flags, values):
            return None
    if name == "diff":
        plumbing = _diff_arguments(args)
        if plumbing is None:
            return None
        name, args = plumbing[0], plumbing[1:]
    if name in ("log", "show", "diff-index", "diff-tree"):
        args = ["--no-ext-diff", "--no-textconv", "--submodule=short", *args]
    return [name, *args]


def hardening_options() -> list[str]:
    settings = {
        "safe.bareRepository": "explicit",
        "core.fsmonitor": "false",
        "core.hooksPath": "NUL",
        "core.alternateRefsCommand": "exit",
        "column.ui": "never",
        "log.showSignature": "false",
        "log.diffMerges": "separate",
        # Signature checks can also be asked for by a format or a sort order.
        "gpg.program": MISSING_PROGRAM,
        "gpg.openpgp.program": MISSING_PROGRAM,
        "gpg.x509.program": MISSING_PROGRAM,
        "gpg.ssh.program": MISSING_PROGRAM,
    }
    options = ["--no-pager"]
    for key, value in settings.items():
        options += ["-c", f"{key}={value}"]
    return options


def git_environment() -> dict[str, str]:
    return clean_env() | {
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "none",
        "GIT_TERMINAL_PROMPT": "0",
    }


def find_git() -> Path:
    """Find git on PATH only. Windows would otherwise look in the current folder first."""
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        folder = Path(entry.strip('"'))
        if folder.is_absolute() and (folder / "git.exe").is_file():
            return folder / "git.exe"
    raise FileNotFoundError("Git is not installed or not on PATH")


@lru_cache(maxsize=4)
def _version(git: Path, modified: int) -> tuple[int, ...]:
    reply = subprocess.run(
        [git, "version"],
        cwd=SYSTEM,
        env=git_environment(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        creationflags=subprocess.CREATE_NO_WINDOW,
        check=True,
    )
    found = re.search(r"(\d+)\.(\d+)", reply.stdout)
    return tuple(int(part) for part in found.groups()) if found else (0, 0)


def run_git(folder: Path, arguments: list[str]) -> dict:
    """Run arguments that came from read_only_git_arguments."""
    git = find_git()
    if _version(git, git.stat().st_mtime_ns) < MIN_VERSION:
        raise RuntimeError("Read-only git needs Git for Windows 2.45 or newer")
    return run_process(
        [git, *hardening_options(), *arguments], folder, env=git_environment(), timeout=30
    )

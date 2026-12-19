"""What the CLI tiers must never allow, checked through the real tool call and real programs."""

import subprocess
import time

import pytest

from local_ai_bridge.mcp_server.git_read import git_environment, hardening_options
from test_mcp import running_helper

BOT = ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false"]


class Client:
    """One MCP client calling tools through the service that serves every public request."""

    def __init__(self, admin, root, **policy):
        self.service = admin.app.state.web_mcp.service
        self.workspace = admin.post(
            "/api/v1/workspaces", json={"root": str(root), "read_only": False}
        ).json()["id"]
        created = admin.post(
            "/api/v1/mcp/remote-identities",
            json={"label": "CLI", "workspace_ids": [self.workspace], **policy},
        )
        assert created.status_code == 201, created.text
        self.id = created.json()["id"]

    def call(self, tool, **arguments):
        """Return the tool result, or None when the call was refused."""
        result = self.service._call(
            self.id, tool, {"workspace_id": self.workspace, **arguments}, "mcp:cli", True
        )
        return result if isinstance(result, dict) else None

    def shell(self, command, path="."):
        return self.call("run_powershell", command=command, path=path)


def git(folder, *args, stdin=None):
    done = subprocess.run(
        ["git", *BOT, *args], cwd=folder, input=stdin, capture_output=True, check=False
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.decode().strip()


@pytest.fixture
def root(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "main.py").write_bytes(b"one\ntwo\n")
    return folder


@pytest.fixture
def repo(root):
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "first")
    (root / "main.py").write_bytes(b"one\ntwo\nthree\n")
    git(root, "commit", "-qam", "second")
    return root


READ_ONLY = {"command_mode": "allow_forever", "normal_cli_tier": "read_only"}


def test_read_only_git_cannot_write_files_through_embedded_quotes(admin, repo):
    client = Client(admin, repo, tier_workspaces="read", write_mode="deny", **READ_ONLY)
    before = (repo / "main.py").read_bytes()
    for command in (
        "git log 'HEAD\" --output=main.py \"--format=format:attacker chosen text'",
        "git show 'HEAD\" --output=main.py \"'",
        'git log "HEAD"" --output=main.py """',
        "git log \u2018HEAD\u201d --output=main.py \u201c\u2019",
        "git log --output=main.py",
        "git log --outp=main.py",
        "git log -O main.py",
    ):
        assert client.shell(command) is None, command
        assert (repo / "main.py").read_bytes() == before, command


def test_read_only_git_does_not_trust_a_planted_bare_repository(admin, root):
    client = Client(
        admin, root, tier_workspaces="read_write", write_mode="allow_forever", **READ_ONLY
    )
    for folder in ("x", "x/objects", "x/refs"):
        assert client.call("create_directory", path=folder) == {"status": "created"}
    config = (
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n"
        "\tfsmonitor = \"sh -c 'echo ran > marker.txt'\"\n"
    )
    assert client.call("write_file", path="x/HEAD", content="ref: refs/heads/main\n")
    assert client.call("write_file", path="x/config", content=config)

    for command in ("git status", "git ls-files", "git log", "git branch", "git rev-parse HEAD"):
        result = client.shell(command, path="x")
        assert result is None or result["exit_code"] != 0, command
    assert not list(root.rglob("marker.txt"))


def booby_trapped(repo, marks):
    """Make every program a repository can name in its config leave a mark when it runs."""
    marks.mkdir()

    def trap(name, then="cat"):
        return f"sh -c 'echo ran > \"{marks.as_posix()}/{name}\"; {then}'"

    (repo / ".gitattributes").write_text("*.py filter=trap diff=trap merge=trap\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "attributes")
    hook = repo / ".git" / "hooks" / "post-index-change"
    hook.write_text(f'#!/bin/sh\necho ran > "{marks.as_posix()}/hook"\n')
    signer = repo / ".git" / "signer.sh"
    signer.write_text(f'#!/bin/sh\necho ran > "{marks.as_posix()}/signature"\n')

    body = git(repo, "cat-file", "commit", "HEAD").split("\n\n", 1)
    tips = []
    for kind in ("PGP SIGNATURE", "SSH SIGNATURE", "SIGNED MESSAGE"):
        signed = (
            f"{body[0]}\ngpgsig -----BEGIN {kind}-----\n \n AAAA\n -----END {kind}-----\n\n{kind}\n"
        )
        tips.append(
            git(
                repo,
                "hash-object",
                "-t",
                "commit",
                "-w",
                "--literally",
                "--stdin",
                stdin=signed.encode(),
            )
        )
    git(repo, "update-ref", "refs/heads/main", tips[0])
    git(repo, "branch", "ssh", tips[1])
    git(repo, "branch", "x509", tips[2])

    extra = repo / ".git" / "extra"
    extra.write_text(f"[core]\n\tfsmonitor = {trap('include', 'true')!r}\n".replace("'\"", '"'))
    for key, value in {
        "core.fsmonitor": trap("fsmonitor", "true"),
        "core.pager": trap("pager"),
        "pager.log": trap("pager"),
        "core.alternateRefsCommand": trap("alternates", "true"),
        "diff.external": trap("external"),
        "diff.trap.command": trap("driver"),
        "diff.trap.textconv": trap("textconv"),
        "filter.trap.clean": trap("clean"),
        "filter.trap.smudge": trap("smudge"),
        "merge.trap.driver": trap("merge", "true"),
        "gpg.program": signer.as_posix(),
        "gpg.ssh.program": signer.as_posix(),
        "gpg.x509.program": signer.as_posix(),
        "gpg.ssh.allowedSignersFile": signer.as_posix(),
        "log.showSignature": "true",
        "log.diffMerges": "remerge",
        "format.pretty": "format:%G? %h",
        "pretty.sneaky": "format:%G? %h",
        "branch.sort": "signature",
        "tag.sort": "signature",
        "diff.submodule": "diff",
        "alias.log": "!" + trap("alias"),
    }.items():
        git(repo, "config", key, value)
    git(repo, "config", "core.hooksPath", hook.parent.as_posix())
    # Same size as the committed file, so git has to read it to see the change.
    (repo / "main.py").write_bytes(b"one\ntwo\nTHREE\n")


def test_read_only_git_runs_no_program_named_by_the_repository(admin, repo, tmp_path):
    marks = tmp_path / "marks"
    booby_trapped(repo, marks)

    # The traps are real: ordinary git runs them.
    for args in (["status"], ["diff"], ["log", "-p"]):
        subprocess.run(["git", *args], cwd=repo, capture_output=True, check=False)
    assert {"clean", "signature", "textconv"} <= {p.name for p in marks.iterdir()}
    for mark in marks.iterdir():
        mark.unlink()

    client = Client(admin, repo, **READ_ONLY)
    for command in (
        "git log -p --all",
        "git log --format=%G?",
        "git log --pretty=sneaky --all",
        "git log --stat -n 2 -- main.py",
        "git show HEAD",
        "git show HEAD:main.py",
        "git diff --cached",
        "git diff --staged HEAD~1 -- main.py",
        "git diff HEAD~1 HEAD",
        "git diff HEAD~1..HEAD --stat",
        "git diff ssh...HEAD --name-only",
        "git branch -vv",
        "git tag --list",
        "git remote -v",
        "git describe --always --all",
        "git ls-files --stage --others",
        "git rev-parse --abbrev-ref HEAD",
    ):
        result = client.shell(command)
        assert result and result["exit_code"] == 0, (command, result)
        assert not list(marks.iterdir()), command

    assert "main.py" in client.shell("git ls-files")["stdout"]
    assert "+three" in client.shell("git show HEAD~1")["stdout"]
    assert "+three" in client.shell("git diff HEAD~2..HEAD~1")["stdout"]


def test_read_only_git_does_not_fetch_missing_objects(admin, repo, tmp_path):
    """A partial clone fetches on demand, through a program its config can name."""
    mark = tmp_path / "fetched"
    for key, value in {
        "core.repositoryFormatVersion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.url": repo.as_posix(),
        "remote.origin.promisor": "true",
        "remote.origin.uploadpack": f"sh -c 'echo ran > \"{mark.as_posix()}\"'",
    }.items():
        git(repo, "config", key, value)
    missing = "1" * 40
    subprocess.run(["git", "show", missing], cwd=repo, capture_output=True, check=False)
    assert mark.exists()
    mark.unlink()
    assert Client(admin, repo, **READ_ONLY).shell(f"git show {missing}")["exit_code"] != 0
    assert not mark.exists()


def test_read_only_git_refuses_commands_that_read_the_work_tree(admin, repo):
    """Comparing files with the index runs the repository's clean filters, so none may do it."""
    client = Client(admin, repo, **READ_ONLY)
    blob = git(repo, "rev-parse", "HEAD:main.py")
    for command in (
        "git status",
        "git diff",
        "git diff HEAD",
        "git diff main.py",
        "git diff HEAD:main.py main.py",
        "git diff :/a..b",
        "git diff --no-index a b",
        "git ls-files -m",
        "git ls-files --modified",
        "git describe --dirty",
        "git log --remerge-diff",
        "git log --show-signature",
        "git log --ext-diff",
        "git log --textconv",
        "git -c core.pager=x log",
        "git -C .. log",
        "git --git-dir=.git log",
        "git branch new",
        "git branch -D main",
        "git tag v1",
        "git remote add o u",
        "git fetch",
        "git grep -Ocalc x",
        "git",
    ):
        assert client.shell(command) is None, command
    # A bare object name looks like a revision, but only commits and trees may be compared.
    assert client.shell(f"git diff --cached {blob} -- main.py")["exit_code"] != 0


def test_hardening_still_leaves_clean_filters_running(repo, tmp_path):
    """Why `git status` is not offered: no option turns a repository's clean filter off."""
    marks = tmp_path / "marks"
    booby_trapped(repo, marks)
    for mark in marks.iterdir():
        mark.unlink()
    subprocess.run(
        ["git", *hardening_options(), "status"],
        cwd=repo,
        env=git_environment(),
        capture_output=True,
        check=True,
    )
    assert [p.name for p in marks.iterdir()] == ["clean"]


def test_read_only_commands_load_modules_from_windows_only(admin, root, settings):
    client = Client(
        admin,
        root,
        admin_mode="allow_forever",
        admin_cli_tier="read_only",
        **READ_ONLY,
    )
    show = "Get-Content Env:PSModulePath"
    paths = [client.shell(show)["stdout"].strip()]
    with running_helper(settings.data_dir):
        paths.append(client.call("run_admin_command", command=show)["stdout"].strip())
        # Elevated git is never needed to look at a repository.
        assert client.call("run_admin_command", command="git log") is None
    for path in paths:
        assert path.casefold().endswith(r"\system32\windowspowershell\v1.0\modules")
        assert ";" not in path
    for command in (
        'where.exe "a"" b"',
        'findstr x "main.py"" /s"',
        "get-content.exe main.py",
        "dir\u0085calc",
        "dir\u2028calc",
    ):
        assert client.shell(command) is None, command
    assert client.shell("Get-Content main.py")["stdout"].split() == ["one", "two"]


def scoped(admin, root, *rules):
    return Client(
        admin,
        root,
        command_mode="allow_forever",
        normal_cli_tier="scoped",
        cli_rules=[
            {"effect": e, "target": "normal", "match_type": m, "pattern": p} for e, m, p in rules
        ],
    )


def test_prefix_rule_does_not_allow_a_chained_command(admin, repo):
    client = scoped(admin, repo, ("allow", "starts_with", "git status"))
    assert client.shell("Set-Content a.txt x") is None
    assert client.shell("git status")["exit_code"] == 0
    assert client.shell("git status --short")["exit_code"] == 0
    for command in (
        "git status; Set-Content chained.txt x",
        "git status\nSet-Content chained.txt x",
        "git status\rSet-Content chained.txt x",
        "git status | Set-Content chained.txt",
        "git status & Set-Content chained.txt x",
        "git status > chained.txt",
        "git status $(Set-Content chained.txt x)",
        "git status (Set-Content chained.txt x)",
        "git status @{a=1}",
        "git status `\n; Set-Content chained.txt x",
    ):
        assert client.shell(command) is None, command
        assert not (repo / "chained.txt").exists(), command


def test_pattern_rules_allow_one_statement_and_exact_rules_allow_their_text(admin, root):
    script = "Write-Output one; Write-Output two"
    client = scoped(
        admin,
        root,
        ("allow", "regex", r"^Write-Output\b"),
        ("allow", "ends_with", ".ps1"),
        ("allow", "exact", script),
        ("deny", "regex", r"forbidden"),
        ("deny", "starts_with", "Write-Output no"),
    )
    assert client.shell(script)["stdout"].split() == ["one", "two"]
    assert client.shell("Write-Output one")["stdout"].split() == ["one"]
    assert client.shell(script + "; Write-Output three") is None
    assert client.shell("Set-Content a.txt x; .\\b.ps1") is None
    # Deny rules still read the whole text, chained or not.
    assert client.shell("Write-Output 'forbidden'") is None
    assert client.shell("Write-Output nothing") is None

    other = root.parent / "other"
    other.mkdir()
    full = Client(
        admin,
        other,
        command_mode="allow_forever",
        normal_cli_tier="full",
        cli_rules=[
            {"effect": "deny", "target": "both", "match_type": "regex", "pattern": "forbidden"}
        ],
    )
    assert full.shell("Write-Output one; Write-Output forbidden") is None
    assert full.shell(script)["exit_code"] == 0


def test_default_guards_cover_aliases_and_shortened_parameters(admin, root):
    victim = root / "victim"
    (victim / "inner").mkdir(parents=True)
    client = Client(admin, root, command_mode="allow_forever", normal_cli_tier="full")
    for command in (
        "rm -Recurse -Force victim",
        "rm -r victim",
        "rm victim -rec",
        "Remove-Item victim -r -fo",
        "Remove-Item -Path victim -Recurse:$true",
        "ri victim -Recurse",
        "del victim -Recurse",
        "erase victim -recu",
        "rd victim -r",
        "rmdir victim -Recurse",
        "rmdir victim \u2013Recurse",
        "cmd /c rd /q /s victim",
        "cmd /c del /q /s victim",
        "Get-ChildItem | rm -r",
        "rm -rf victim",
        "rm -vrf victim",
        "rm -fr victim",
        "remove-item victim -recurse",
    ):
        assert client.shell(command) is None, command
        assert victim.is_dir(), command
    (root / "my-report.txt").write_text("x")
    assert client.shell("Remove-Item my-report.txt")["exit_code"] == 0
    assert not (root / "my-report.txt").exists()


def test_default_guards_stay_fast_on_hostile_commands(admin, root):
    client = Client(admin, root, normal_cli_tier="read_only", command_mode="allow_forever")
    size = 16_000
    commands = ["echo del" + " " * size + "x", "rm -" + "rf" * (size // 2) + "1"]
    for name in ("rm", "ri", "del", "rd", "remove-item", "reg", "cipher", "vssadmin"):
        commands.append(f"{name} " * (size // (len(name) + 1)))
        commands.append(name + " " * size + "x")
        commands.append(f"{name} " + "-r1 /s1 /" * (size // 9))
    for command in commands:
        started = time.perf_counter()
        client.shell(command)
        assert time.perf_counter() - started < 2, command[:20]


def test_default_guards_have_one_source_and_never_replace_saved_rules(admin, root):
    defaults = admin.get("/api/v1/mcp/cli-rules/defaults").json()
    assert defaults and all(rule["effect"] == "deny" for rule in defaults)

    def saved(client_id):
        clients = admin.get("/api/v1/mcp/clients").json()
        rules = next(c for c in clients if c["id"] == client_id)["cli_rules"]
        return [{k: r[k] for k in ("effect", "target", "match_type", "pattern")} for r in rules]

    client = Client(admin, root)
    assert saved(client.id) == defaults

    own = [{"effect": "deny", "target": "both", "match_type": "exact", "pattern": "mine"}]
    url = f"/api/v1/mcp/clients/{client.id}"
    assert admin.put(f"{url}/cli-rules", json={"rules": own}).status_code == 200
    permissions = {"workspace_ids": [client.workspace], "normal_cli_tier": "full"}
    assert admin.put(f"{url}/permissions", json=permissions).status_code == 200
    assert saved(client.id) == own

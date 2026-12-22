# Local Workspace & System Access over MCP

Local AI Bridge exposes MCP tools through **Web MCP Connectors** (Gemini, Claude, ChatGPT, Perplexity, VS Code, or custom OAuth 2.1 MCP clients) on the isolated tunnel listener (default `127.0.0.1:8788` for external proxies, ephemeral port for embedded ngrok) and the optional **external OAuth TLS listener** (`remote.py`).

## Tools (16)

| Tool | Scope & behavior |
| --- | --- |
| `list_workspaces` | Lists assigned workspace IDs and fixed drives (when Full PC tiers are enabled) with effective tier & CLI permissions. |
| `list_directory`, `search_files`, `search_text`, `read_file`, `get_project_summary` | Read-only inspection tools respecting the target path's tier level (`none` blocks, `read` or `read_write` allows). |
| `write_file`, `edit_file`, `create_directory`, `delete_file` | Mutating file tools requiring `read_write` on the target path's tier (and non-`read_only` workspace) plus `write_mode` (`ask` or `allow_forever`). |
| `run_command` | Built-in `ver` / `count_lines` diagnostic governed by `normal_cli_tier` and `command_mode`. |
| `run_powershell` | Arbitrary UTF-8 PowerShell execution in a Win32 Kill-on-Close Job Object (30s cap, captures `stdout`, `stderr`, `exit_code`), governed by `normal_cli_tier` (`none` / `read_only` / `scoped` / `full`) and `command_mode`. |
| `run_admin_command` | Elevated PowerShell or named Windows maintenance task (`check_windows_image`, `verify_system_files`, `flush_dns`) via persistent Named-Pipe UAC helper (captures `stdout`, `stderr`, `exit_code`), governed by `admin_cli_tier` and `admin_mode`. |
| `browser_task` | Fresh headless Chrome/Edge via Playwright (HTTPS or loopback HTTP, up to 8 CSS steps), governed by `browser_mode`. |
| `request_feature` | Auto-allowed for every active MCP client (no approval prompt). Stores a feature request (`title`, `description`, `priority`, optional `category` and `details`) in local SQLite `feedback` and logs `mcp.request_feature` in `audit_events`. |
| `report_bug` | Auto-allowed for every active MCP client (no approval prompt). Stores a bug report (`title`, `description`, `severity`, optional `category` and `details`) in local SQLite `feedback` and logs `mcp.report_bug` in `audit_events`. |

## Scoped Approvals & Session Tracking

- **`deny`**: tool disabled and omitted from `tools/list`.
- **`ask`**: first call returns `{"status":"pending","approval_id":"..."}`. Reviewing in Local AI Bridge offers four choices:
  - **Deny**: rejects the retry.
  - **Approve once**: allows one matching retry within 5 minutes.
  - **Allow for session**: remembers the grant for `(client_id, session_key, category)` — scoped to `mcp-session-id` for stateful MCP clients (or active sharing session for stateless callers) until session close, sharing stop, or manual **Clear session grants**.
  - **Allow forever**: persists `allow_forever` in SQLite for that category and executes future calls immediately.
- **`allow_forever`**: executes immediately without `pending`.

## 3-Level File Tiers & Full PC Access

Each client configures 6 independent file tiers (`none`, `read`, `read_write`):
1. `tier_workspaces` (default `read`)
2. `tier_user_files` (Full PC fixed drives via `DRIVE_FIXED`, default `none`)
3. `tier_system` (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData`, default `none`)
4. `tier_ssh_secrets` (`.ssh`, `.env`, `*.pem`, `*.key`, `.git`, credentials, default `none`)
5. `tier_browser_data` (`User Data`, `Chrome`, `Edge`, `Firefox`, `Cookies`, `Login Data`, default `none`)
6. `tier_databases` (`*.sqlite*`, `*.db`, default `none`)

Standalone sensitive tiers (`ssh_secrets`, `browser_data`, `databases`) work on matching paths under user directories even while `user_files` is `none`. Unrelated user files, Local AI Bridge's active `data_dir` (`bridge.sqlite3`, `bridge.log`, `bridge.log.tmp`, `admin.dpapi`, `admin-helper.dpapi`), and reparse-point checks remain strictly guarded.

## CLI Tiers, Rules & Dual-Mode UAC

- **`none`**: disabled.
- **`read_only`**: a fixed list of inspection commands (`Get-ChildItem`, `Get-Content`, `Get-Process`, `Get-Service`, `Test-Path`, `where.exe`, `findstr`, etc.).
  - Rejects shell chaining, subexpressions, scriptblocks, and redirects (`;`, `|`, `&`, `` ` ``, `$`, `>`, `<`, `(`, `)`, `{`, `}`, line breaks) and any argument that contains a double quote.
  - Loads PowerShell modules from the Windows folder only, so a module placed in the user's Documents folder is not used.
  - These commands run as you and can read any file your account can read, including files outside the assigned workspaces and `bridge.log`.
  - **Git** runs without PowerShell, from a fixed list of subcommands and options: `log`, `show`, `diff` (between two commits, or `--cached`), `branch`, `tag`, `remote`, `describe`, `ls-files` and `rev-parse`. The bridge turns off the hooks, pagers, external diffs, text converters, signature programs, file monitors, and network fetches that a repository can configure, and ignores bare repositories found by folder. Git for Windows 2.45 or newer is required.
  - **Not available:** `git status`, `git diff` against the work tree, and `git ls-files -m`. Git passes changed files through the repository's own `filter.*.clean` programs for these, and has no option to turn that off. In a repository you trust, use the `scoped` tier with an `exact` rule for `git status`.
  - Git is not available to `run_admin_command` in this tier.
- **`scoped`**: evaluated against per-account `cli_rules` (`effect`: `allow`/`deny`, `target`: `normal`/`admin`/`both`, `match_type`: `exact`/`starts_with`/`ends_with`/`regex`). `deny` takes precedence over `allow`.
  - An `exact` allow rule permits only the text you entered, which may contain several statements.
  - `starts_with`, `ends_with` and `regex` allow rules permit one statement. Text containing any of the characters listed above is refused.
  - A pattern does not limit the rest of the statement. `starts_with` `git` allows every git command and option, including ones that write files or run programs.
  - An allowed program behaves as it normally does. `git status` run through a rule can start programs named in that repository's configuration.
  - `deny` rules check the whole text and apply to every tier.
- **Default `deny` rules**: new accounts start with rules for disk, shutdown and recursive-delete commands, including `Remove-Item` aliases and shortened parameters. They guard against common accidents. They are not a security boundary, because PowerShell can spell the same action in many other ways. Accounts you already have keep their saved rules. Use **Tool access → Add missing default guards** to add the current ones.
- **`full`**: arbitrary PowerShell.
- **UAC persistence modes:**
  - **Portable / Session mode**: spawns an elevated Named-Pipe helper once per Local AI Bridge launch via `ShellExecuteEx(runas)` (verifies connecting client PID matches Local AI Bridge's parent PID and auto-exits when Local AI Bridge exits).
  - **Portable / Session mode**: spawns an elevated child helper via `ShellExecuteEx(..., "runas")` once per app launch and across reboots (works everywhere, prompts once per launch).
  - **Installed Service/Task mode**: registers a `Highest` Scheduled Task (`--admin-helper-task`) pointing to a non-user-writable, non-user-owned `Program Files` binary and verifies the connecting client PID and image path match that binary for zero UAC prompts across reboots (refused on portable/user-writable paths).

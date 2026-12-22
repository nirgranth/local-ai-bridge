# Local AI Bridge · Project Plan & Status

Version 0.1.5 (MCP-Only) · 22 December 2026 · Windows 10/11 x64

Update this status table and the [verification log](docs/IMPLEMENTATION.md) as work continues. [Setup and build instructions](README.md) are maintained separately.

## Status at a glance

| Area | Implemented and checked locally | Remaining acceptance work |
| --- | --- | --- |
| Foundation & Database | Python 3.14, uv, FastAPI, singular clean SQLite schema (`backend/src/local_ai_bridge/schema.sql`), DPAPI `admin.dpapi`, rate and body limits, audit events | Keep clean schema initialization, idempotency, and rollback tests passing. |
| Web MCP & Remote OAuth | Multi-account Web MCP (`Gemini, Claude, ChatGPT, Perplexity, VS Code, custom` OAuth 2.1 + PKCE S256 + 10-minute pairing code) on isolated port `8788` (external proxy: Tailscale Funnel, Cloudflare named tunnel, or self-run ngrok) or embedded ngrok, plus optional `remote.py` TLS RS256 listener | Test live external tunnel + live AI clients across multiple accounts. |
| Tiered File & Full PC Access | 16 MCP tools (including auto-allowed `request_feature` and `report_bug` persisted to local SQLite `feedback`), Win32 handle/reparse-point checks, 6 independent 3-level tiers (`none` / `read` / `read_write`) across `workspaces`, `user_files` (Full PC `DRIVE_FIXED`), `system`, `ssh_secrets`, `browser_data`, and `databases` (standalone sensitive tiers work with `user_files='none'`), plus hard Local AI Bridge `data_dir` protection | Exercise live Full PC browsing and tiered denials against a real connected AI account. |
| Scoped Approvals & CLI Policy | 4-decision approvals (`deny` / `once` / `session` / `forever`), surface-scoped stateful `mcp-session-id` + stateless epoch fallback, 4-tier CLI policies (`none` / `read_only` / `scoped` / `full`) with `exact`/`starts_with`/`ends_with`/`regex` allow/deny rules, arbitrary PowerShell | Verify live UAC prompts and session revocations in an interactive desktop session. |
| Persistent UAC & Desktop | Dual-mode Named-Pipe DPAPI UAC helper (`portable` 1-prompt/launch with parent PID check vs `Program Files` Scheduled Task `--admin-helper-task` with trusted binary/PID/ACL/owner verification), 6-section React/Tauri dashboard (`Overview`, `MCP connections`, `Workspaces`, `Logs`, `Feedback`, `Settings`), NSIS setup + portable EXE, `scripts/build.ps1` | Test installer, Scheduled Task UAC registration, upgrade, data retention, and uninstall on clean Windows 10/11 x64 systems; code signing remains open. See [release checks](docs/RELEASE.md). |

## Architecture decisions

1. **MCP-only scope.** Local AI Bridge serves solely as a hardened local MCP host for Web MCP AI clients and optional external OAuth (`remote.py`).
2. **One backend.** Python runs the full service. React and TypeScript render the dashboard. The small Rust component exists for Tauri's Windows host, private IPC, file picker, child lifecycle, and application settings.
3. **Runtime.** The pinned Python is 3.14. Python, Node, and Rust are build prerequisites only for a source checkout; packaged builds embed the Python runtime.
4. **Separate credentials.** Each AI web account uses a dedicated OAuth Client ID and DPAPI-encrypted Client Secret plus a 10-minute pairing code. External OAuth uses pinned RS256 JWTs mapped to dedicated `mcp_clients` rows. The local admin token (`admin.dpapi`) stays strictly inside Tauri IPC / local CLI.
5. **Safety & defaults.** Management stays bound to `127.0.0.1:8787` with `Origin` headers rejected. Workspaces default to `read_only`, sensitive Full PC tiers default to `none`, CLI execution defaults to `none`, and write/command/admin/browser tools default to `deny`.
6. **Surface-scoped sessions.** Web MCP tunnel start/stop invalidates only `web_mcp` sessions and session grants; active external OAuth (`remote.py`) stateful sessions remain intact.
7. **Dual-mode UAC elevation.** Portable/user-folder builds use Portable / Session mode (one UAC prompt per launch, enforcing connecting client PID == parent PID). Installed `Program Files` builds with non-admin-writable, non-user-owned ACLs can register a `Highest` Scheduled Task (`--admin-helper-task`) enforcing both trusted image path and parent PID checks on startup and every pipe connection.

## Acceptance order

1. Build from scratch with `.\scripts\build.ps1` (or run the portable EXE / install the setup candidate). Confirm health, service lifecycle, UAC status, and backup.
2. Register a disposable workspace, configure tiered file access and scoped CLI rules, edit and save Tool access in the UI, and verify `once` / `session` / `forever` approval isolation and revocation.
3. Verify [Web MCP](README.md#connect-an-ai-client) over an external proxy (`8788`) or embedded ngrok: pair an account, list workspaces/drives, test standalone sensitive tiers and PowerShell rules, rotate credentials, and stop sharing.
4. Test installer, Scheduled Task UAC registration (when installed under `Program Files`), data retention, and uninstall on clean Windows 10 and 11 x64 systems.

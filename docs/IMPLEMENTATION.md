# Local AI Bridge Implementation & Verification

Clean MCP-only Local AI Bridge supporting multi-account Web MCP (`Gemini, Claude, ChatGPT, custom` on port `8788` / embedded ngrok), optional external OAuth (`remote.py`), workspaces, audit logs, tiered Full PC permissions, scoped CLI rules, and dual-mode UAC elevation.

## Clean Architecture Summary

- **Single SQLite Schema (`backend/src/local_ai_bridge/schema.sql`, `database.py`, `scripts/pack.ps1`)**:
  - Replaced `backend/src/local_ai_bridge/migrations/` (`001_foundation.sql`–`011_fix_legacy_cli_tier.sql`), `migrations/README.md`, and `schema_migrations` runner/upgrade logic with a single `schema.sql` applied directly via `CREATE TABLE IF NOT EXISTS`.
  - Contains only the 10 active tables (`audit_events`, `mcp_clients`, `workspaces`, `mcp_grants`, `web_clients`, `web_endpoint`, `web_sessions`, `cli_rules`, `app_settings` seeded with `uac_mode = 'portable'`, `feedback`) and current columns only.
  - PyInstaller (`scripts/pack.ps1`) bundles `schema.sql` directly into `local_ai_bridge`.
- **Clean Permission & API Model (`management.py`, `tools.py`, `api/health.py`, `main.py`)**:
  - Removed deprecated compatibility columns/fields (`allow_write`, `allow_commands`, `allow_shell`, `allow_admin`, `allow_browser`, `allow_full_pc`, `full_pc_read_only`) from `mcp_clients`, `Grants`, `clients()`, `set_grants()`, `decide()`, and `list_workspaces`.
  - Removed deprecated `approve` bool fallback from `Decision` (now requires `decision: "deny" | "once" | "session" | "forever"`).
  - Removed `stage` and `schema_version` from `/api/v1/status` and `app.state`.
- **Desktop & CSS Cleanup (`desktop/src/`, `desktop/tests/dashboard.spec.ts`)**:
  - Removed legacy fields and `schema_version` from `desktop/src/types/index.ts`, `Settings.tsx`, and `dashboard.spec.ts`.
  - Reused `hasAnyFullPc()` in `Overview.tsx` and `WebConnectors.tsx` instead of `allow_full_pc`.
  - Removed unused `IssuedKey` (`UI.tsx`), `amount` (`hub.ts`), and dead CSS rules (`styles.css`).
- **Docs & Tests Cleanup**:
  - Updated `README.md`, `PROJECT_PLAN.md`, and `docs/*.md` to document only the current clean MCP-only architecture and singular `schema.sql`.
  - Rewrote `backend/tests/test_database.py` for clean schema init, idempotency, settings preservation, missing-schema failure, and rollback on invalid SQL.
  - Updated `backend/tests/test_web_mcp.py` and `backend/tests/test_mcp.py` to use only `write_mode`, `command_mode`, `admin_mode`, `browser_mode`, `normal_cli_tier`, `admin_cli_tier`, and `tier_*` (dropping legacy `allow_shell` consistency assertions).

- **Review Fixes (after `2852a7a`)**:
  - `approvals.py`: `clear_session(client_id, session_key=None)` now also purges matching tickets when `session_key is None` so clearing session grants prevents previously session-approved actions from running from cached tickets within the 5-minute TTL. Added regression test `test_clear_session_grants_purges_approved_ticket_before_retry`.
  - `permissions.py`: removed unused `BLOCKED` constant.
  - `management.py`: tightened `create_identity()` annotation from `Grants` to `NewClient`.

- **Review Fixes (after `6a53044`)**:
  - `admin_helper.py`, `desktop.py`, `api/health.py`: added `timeout=5` with `subprocess.TimeoutExpired` handling to `query_scheduled_task()`, made `AdminBridge.is_alive()` non-blocking via `lock.acquire(blocking=False)` + `_state_lock`/`_running` snapshot, and changed `/api/v1/status` to a sync `def` handler so it runs in the threadpool without stalling the asyncio event loop. Added regression test `test_status_nonblocking_while_admin_bridge_lock_held`.
  - `approvals.py`, `server.py`: added shared `_drop_sessions()` / `purge_sessions()` helper on `Approvals` and updated `MCPService.bump_epoch()` to purge matching `approvals.tickets` alongside `session_grants`. Extended `test_bump_epoch_preserves_remote_sessions` to assert `web_mcp` tickets are purged and `remote` tickets preserved.

- **Tunnel Thread-Safety, Async `uac_status`, and Feedback Tools (after `33bc236`)**:
  - `web_mcp/tunnel.py`, `api/health.py`, `backend/tests/test_web_mcp.py`: added atomic `Tunnel._snapshot()` used by `running` and `status()`, local-variable snapshot in `Tunnel.forget()`, and made `/api/v1/status` `async def` calling `await asyncio.to_thread(_read_uac, ...)` so `uac_status` never blocks the event loop. Added regression test `test_tunnel_status_snapshot_handles_concurrent_close`.
  - `schema.sql`, `mcp_server/tools.py`, `mcp_server/management.py`, `mcp_server/server.py`: added unified `feedback` table (`kind IN ('feature', 'bug')`, `status IN ('open', 'in_progress', 'resolved', 'dismissed')`, strict CHECK constraints for `severity` vs `priority`, `ON DELETE CASCADE`), auto-allowed `request_feature` and `report_bug` MCP tools (16 tools total; no approval prompt, rejected for revoked clients, audited as `mcp.request_feature` / `mcp.report_bug`), and management API endpoints `GET /api/v1/feedback` (optional `kind`/`status` filters), `PATCH /api/v1/feedback/{id}`, and `DELETE /api/v1/feedback/{id}`.
  - `desktop/src/pages/Feedback.tsx`, `desktop/src/main.tsx`, `desktop/src/types/index.ts`, `desktop/tests/dashboard.spec.ts`: added `Feedback` dashboard tab to list, filter, inspect, update status, and delete feature requests and bug reports; added Playwright coverage and viewport overflow check.
  - `backend/tests/test_database.py`, `backend/tests/test_mcp.py`, `backend/tests/test_web_mcp.py`, `backend/tests/test_remote.py`: added `test_feedback_table_constraints_and_cascade` and `test_request_feature_and_report_bug_lifecycle`; updated existing tool-count assertions from `6`/`14` to `8`/`16`.
  - Updated `README.md`, `PROJECT_PLAN.md`, `desktop/PRODUCT.md`, `docs/API.md`, `docs/ARCHITECTURE.md`, and `docs/MCP.md`.

- **Review Fixes (after `699053f`)**:
  - `scripts/check_web_release.py`: updated `tools/list` assertion to expect all 8 auto-allowed tools (added `request_feature` and `report_bug`).
  - `backend/src/local_ai_bridge/mcp_server/permissions.py`: extracted module-level `_DEFAULT_TIERS = AccessTiers()` for default arguments in `check_name()`, `relative_parts()`, `workspace()`, and `scan()` to satisfy `B008` across `ruff` versions (`0.17.2` and `0.17.7`).
  - `backend/src/local_ai_bridge/schema.sql`: updated `feedback_created` index to `feedback(created_at DESC)` matching `ORDER BY created_at DESC, rowid DESC`.
  - `desktop/DESIGN.md`: added `Feedback` to the left-rail navigation tabs list.

- **Review Fixes (after `b98c135`)**:
  - `backend/src/local_ai_bridge/middleware.py`, `backend/src/local_ai_bridge/mcp_server/management.py`: raised `MAX_BODY` from `16 * 1024` to `128 * 1024` (128 KiB) so valid worst-case `CliRulesBody` (~59 KB) and `Policy.exclusions` (~17 KB) payloads pass middleware validation, and added `max_length=100` to `Grants.cli_rules`. Added regression test `test_large_management_payloads_and_grants_cli_rules_cap`.
  - `backend/src/local_ai_bridge/mcp_server/admin_helper.py`: treated winerrors `232` (`ERROR_NO_DATA`) and `233` (`ERROR_PIPE_NOT_CONNECTED`) alongside `109` (`ERROR_BROKEN_PIPE`) as clean disconnects in `_read_pipe_line()`, and caught `pywintypes.error` per connection in `serve_pipe()` so a transient abrupt disconnect keeps the helper loop running. Added regression test `test_admin_pipe_survives_client_disconnects`.

- **Review Fixes (after `c3dd205`)**:
  - `backend/src/local_ai_bridge/mcp_server/admin_helper.py`: extracted `_TRANSIENT_PIPE_ERRORS = (109, 232, 233)` and restricted `serve_pipe()`'s `except pywintypes.error:` handler to ignore only transient disconnect codes while re-raising unexpected errors to prevent busy-spinning. Extended `test_admin_pipe_survives_client_disconnects` with `test_admin_pipe_errors_that_are_not_disconnects_propagate`.
  - `backend/src/local_ai_bridge/api/health.py`: closed `dest` cleanly before unlinking unverified backup files when `PRAGMA quick_check` fails. Added `test_backup_failure_removes_unverified_file`.
  - `backend/src/local_ai_bridge/web_mcp/clients.py`: guarded `isinstance(config, dict)` and `isinstance(agent, dict)` in `local_token()` so `agent: null` falls back to top-level `authtoken`. Added `test_local_token_handles_null_agent_in_ngrok_yml`.
  - `backend/src/local_ai_bridge/middleware.py`: raised `MAX_BODY` to `512 * 1024` (512 KiB) to accommodate worst-case Unicode-escaped JSON for 100 512-char regex rules.
  - `desktop/src/pages/MCP.tsx`: disabled `Deny` when `!resolved(review.id)` to match allow buttons.
  - `desktop/src/components/Permissions.tsx`: disabled `Add CLI rule` at 100 rules with an inline note matching `max_length=100`.

- **Rebrand to `Local AI Bridge` (`LAB`)**:
  - Renamed Python package (`backend/src/local_ai_bridge`), distribution/repo slug (`local-ai-bridge`), CLI (`lab`), Tauri app/identifier (`Local AI Bridge` / `app.localaibridge.desktop`), permission (`manage-bridge`), service executable (`lab-service.exe`), desktop binary (`local-ai-bridge.exe`), and installers (`Local AI Bridge_0.1.4_x64-setup.exe`, `Local AI Bridge_0.1.4_x64-portable.exe`).
  - Migrated runtime paths, env vars, tokens, IPC, and schema identifiers cleanly with no backwards-compatibility shims: `%LOCALAPPDATA%\LocalAIBridge`, `bridge.sqlite3` / `bridge-%Y%m%dT%H%M%S-%f.sqlite3`, `LAB_*`, `lab_admin_` / `lab_api_` / `lab_mcp_`, `__Host-lab-session`, `LocalAIBridgeAdminHelper`, `\\.\pipe\lab-admin-*`, `LAB-<hex>` job object, `lab:full-pc:<drive>`, `tier_databases` / `databases` / `guard_bridge_data`.
  - Updated all desktop UI copy, backend and Playwright tests, scripts, lockfiles (`uv.lock`, `desktop/package-lock.json`, `desktop/src-tauri/Cargo.lock`), and Markdown docs (`README.md`, `PROJECT_PLAN.md`, `desktop/*.md`, `docs/*.md`).

- **Public self-check behind Tailscale Funnel**:
  - `web_mcp/probe.py` (split out of `tunnel.py`): on the sharing PC, MagicDNS resolves a Funnel hostname to the PC's own `100.64.0.0/10` address, which can time out while the public ingress works. The self-check now looks up the public address over DNS-over-HTTPS whenever system DNS does not return only public addresses, and connects there while still validating the hostname's certificate.
  - `backend/tests/public_edge.py`: real loopback HTTPS reverse proxy and DNS-over-HTTPS resolver used by every sharing test.
- **Tests run the real code**:
  - `admin_helper.py`: split the elevation check (`serve_pipe`) from the pipe loop (`serve_handoff`) and the Scheduled Task check into `task_matches`, so tests use real named pipes, processes, ACLs and task XML.
- **Loopback `/mcp` framing**: `middleware.py` sends its "local MCP is disabled" replies chunked, like the public listener. Security software on Windows can relabel fixed-length `/mcp` replies as chunked without chunking the body, which breaks HTTP clients.
- **Activity log**: `bridge.log` has no size limit by default. **Settings → Activity log rollover** sets one.
- **Independent review fixes (after `98fad37`)**:
  - `mcp_server/git_read.py`: read-only git runs from an argument list with listed options only. `git status` and work-tree diffs were removed from the tier because repository clean filters cannot be turned off.
  - `cli_policy.py`: non-exact allow rules permit one statement. Default guards cover `Remove-Item` aliases and shortened parameters, and the dashboard reads them from the service.
  - `activity_log.py`: redaction runs before shortening, typed browser text is logged by length, unpaired surrogates are stored as text, and entries for unauthenticated requests are bounded.
  - `web_mcp/probe.py`: a new token and a time limit for each attempt, and a second resolver when the first cannot answer.
  - `middleware.py`: requests with and without the admin token have separate rate limits.
- **Private paths**: `scripts/pack.ps1` remaps Rust source paths, and `scripts/check_private_paths.py` searches every packaged file.

## Checks & Packaging

`.\scripts\build.ps1` runs every check below and stops at the first failure. Artifact hashes for a build are in `dist\SHA256SUMS.txt`.

- `uv sync --locked`, `ruff check` and `ruff format --check` on `backend` and `scripts`.
- `pytest -v --tb=short -W error`.
- `tsc --noEmit` and `vite build`, then the Playwright specs against a live backend.
- `pack_smoke.py` against the frozen `lab-service.exe`, and `cargo test --release --locked -- --include-ignored`.
- `check_private_paths.py` against the desktop executable, its frontend, the frozen service and the installers.

These need a person or a live account and are not automated: approving a UAC prompt, registering the Highest-privilege Scheduled Task, a live ngrok session (`scripts/check_web_release.py`) and a live Tailscale Funnel.

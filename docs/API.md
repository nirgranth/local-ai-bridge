# Local Management API

Base URL `http://127.0.0.1:8787`. All `/api/v1/*` routes require `Authorization: Bearer <admin-token>` (read via `uv run --locked lab token`). Browser `Origin` headers are rejected.

## System & Diagnostics

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/health` | Public health check (`{"status":"ok"}`). |
| GET | `/api/v1/status` | Service status, port, database readiness, pending approvals, `web_mcp`, `remote_mcp`, and `uac` status. |
| GET | `/api/v1/audit` | Latest 200 `audit_events` rows. |
| GET | `/api/v1/logs` | Query structured JSONL activity log (`bridge.log`) with optional `limit`, `offset`, `category`, `level`, `outcome`, and `search` filters. Includes `max_bytes`, `max_mb`, and `write_error`. |
| GET | `/api/v1/logs/settings` | Return current `bridge.log` path, `size_bytes`, `max_bytes`, `max_mb` (`0` = no limit), and `write_error`. |
| PUT | `/api/v1/logs/settings` | Set `{"max_mb": 0..10240}` (strict integer, `0` = unlimited default). Persists `log_max_mb` in SQLite, records `mcp.logs.settings` in `audit_events`, logs `logs.settings`, and trims immediately when lowering a positive limit. |
| DELETE | `/api/v1/logs` | Clear `bridge.log` permanently (records `mcp.logs.clear` in SQLite `audit_events`). |
| POST | `/api/v1/backup` | Creates and verifies a SQLite backup in `%LOCALAPPDATA%\LocalAIBridge\backups`. |
| GET | `/api/v1/feedback` | List latest 200 `feedback` rows (optional `?kind=feature|bug` and `?status=open|in_progress|resolved|dismissed`). |
| PATCH | `/api/v1/feedback/{id}` | Update status (`{"status": "open" | "in_progress" | "resolved" | "dismissed"}`) and log `mcp.feedback.status`. |
| DELETE | `/api/v1/feedback/{id}` | Delete a feedback item and log `mcp.feedback.delete`. |

## Workspaces, MCP Clients & Active Grants

| Method | Path | Behavior |
| --- | --- | --- |
| GET, POST | `/api/v1/workspaces` | List or register non-overlapping local fixed-drive workspace folders (`root`, `read_only`, `exclusions`). |
| PATCH, DELETE | `/api/v1/workspaces/{id}` | Update `read_only` / `exclusions` or remove registration (files stay on disk). |
| GET | `/api/v1/mcp/clients` | List active/revoked MCP identities (`web_client_id`, modes, 6 file tier levels, CLI tiers, `cli_rules`, and `active_session_grants`). |
| POST | `/api/v1/mcp/remote-identities` | Create an external OAuth identity (`label`, `workspace_ids` / tiers / CLI options). |
| PUT | `/api/v1/mcp/clients/{id}/permissions` | Update workspace bindings, approval modes, 3-level file tiers, CLI tiers, and optional `cli_rules` (without `id` fields; `extra="forbid"`). |
| GET | `/api/v1/mcp/cli-rules/defaults` | The default deny rules given to a client created without `cli_rules`. Saved rules of existing clients are never changed. |
| PUT | `/api/v1/mcp/clients/{id}/cli-rules` | Replace custom CLI allow/deny rules (`exact`, `starts_with`, `ends_with`, `regex`). Invalid/unsafe regex returns 422. |
| GET | `/api/v1/mcp/grants` | Return active in-memory `session_grants` (per client, session key, and category) and unconsumed `one_time_approvals`. |
| DELETE | `/api/v1/mcp/clients/{id}/session-grants` | Clear all active in-memory session grants for this client. |
| DELETE | `/api/v1/mcp/clients/{id}/session-grants/{category}` | Revoke one session grant category (`write`, `command`, `admin`, or `browser`) for this client. |
| DELETE | `/api/v1/mcp/clients/{id}` | Revoke client and cancel pending approvals and web credentials. |
| GET | `/api/v1/mcp/approvals` | List pending approval tickets. |
| POST | `/api/v1/mcp/approvals/{id}` | Resolve pending ticket with `{"decision": "deny" | "once" | "session" | "forever"}`. |
| DELETE | `/api/v1/mcp/approvals/{id}` | Cancel an unconsumed `once` approval or pending ticket. |

## Web MCP Connectors & Tunnels

| Method | Path | Behavior |
| --- | --- | --- |
| POST | `/api/v1/web-mcp/clients` | Create an AI web connector (`label`, credentials optional, permissions/tiers/CLI options). |
| POST | `/api/v1/web-mcp/clients/{id}/setup` | Return `client_id`, `client_secret`, and (while sharing) `url` + 10-minute `pairing_code`. |
| POST | `/api/v1/web-mcp/clients/{id}/rotate` | Rotate OAuth credentials and invalidate existing sessions. |
| PUT | `/api/v1/web-mcp/settings` | Configure `provider` (`external` or `ngrok`), `domain`, optional `base_path` (external proxy subpath, e.g. `/apps/8788`), `port` (default `8788`), `rate_limit` (`0` = unlimited, `1–10000` req/min), optional `redirect_uris`, and optional ngrok `authtoken`. |
| POST | `/api/v1/web-mcp/start` | Start isolated public MCP/OAuth listener and run full authenticated MCP self-check (`401` challenge → metadata → `initialize` → `tools/list`). The activity log records the route used (`system DNS` or `public DNS`) as `details.route`. |
| POST | `/api/v1/web-mcp/stop` | Stop public listener (and embedded ngrok if running). |

## Persistent UAC Helper

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/api/v1/system/uac` | Return `mode` (`portable` or `task`), `helper_running`, `task_registered`, `task_eligible`, `executable_path`, `reason`. |
| PUT | `/api/v1/system/uac` | Set `{"mode": "portable" | "task"}` (requires `task_eligible` and `task_registered` for `task`). |
| POST | `/api/v1/system/uac/start` | Start the elevated Named-Pipe helper in the active UAC mode. |
| POST | `/api/v1/system/uac/stop` | Stop the elevated Named-Pipe helper. |
| POST | `/api/v1/system/uac/task` | Register the `Highest` Scheduled Task (refuses user-writable/portable paths with 409). |
| DELETE | `/api/v1/system/uac/task` | Remove the Scheduled Task and reset mode to `portable`. |

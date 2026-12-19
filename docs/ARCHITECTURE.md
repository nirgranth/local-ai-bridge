# Local AI Bridge Architecture · MCP-Only

Local AI Bridge runs a single Python FastAPI/Starlette service (`local_ai_bridge`) paired with a Tauri + React Windows dashboard (`desktop/`).

## Request flow

| Source | Boundary | Destination |
| --- | --- | --- |
| React dashboard | Tauri IPC → stdin/stdout → `pack_backend.py` | Management API (`/api/v1/*`) with internal admin bearer |
| CLI operator | Admin bearer token on `127.0.0.1:8787` | `/api/v1/*` |
| Web AI clients (Gemini, Claude, ChatGPT, Perplexity, VS Code, custom) | Per-account OAuth 2.1 + PKCE S256 + pairing code | External proxy (`127.0.0.1:8788`, optional subpath) or embedded ngrok → isolated `Public` ASGI app → `MCPService` |
| External remote OAuth | Separate TLS listener (`LAB_MCP_TLS_CONFIG`, default `9443`) + RS256 JWT | `remote.Resource` → `MCPService` |
| Elevated Admin CLI | DPAPI handoff + User/Admin-SID Named Pipe (`\\.\pipe\lab-admin-*`) + `GetNamedPipeClientProcessId` / `QueryFullProcessImageNameW` checks | `admin_helper.py` (Portable UAC spawn or `Program Files` Scheduled Task `--admin-helper-task`) |

## Persistence & Modules

- `main.py` / `middleware.py` / `api/health.py`: loopback management app, rate limiting, `admin_token` protection, rejection/mutation logging, `/api/v1/status`, `/api/v1/audit`, `/api/v1/logs`, `/api/v1/logs/settings`, and `/api/v1/backup`.
- `activity_log.py`: thread-safe append-only JSONL logger writing to `data_dir/bridge.log` (unlimited by default; configurable `max_mb` `0–10240` persisted in `app_settings` as `log_max_mb` with atomic trim to the newest half on line boundaries and surfaced `write_error`), automatic secret/hyphenated-key/PEM/Bearer/Basic redaction, bounded streaming server-side search and filtering (`category`, `level`, `outcome`, `search`, `limit`, `offset`), and file clear.
- `database.py` & `schema.sql`: single clean SQLite schema initialized directly with `CREATE TABLE IF NOT EXISTS` and no legacy migration runner (`audit_events`, `mcp_clients`, `workspaces`, `mcp_grants`, `web_clients`, `web_endpoint`, `web_sessions`, `cli_rules`, `app_settings` seeded with `uac_mode = 'portable'` and `log_max_mb = '0'`, `feedback`).
- `web_mcp/`: built-in multi-AI OAuth 2.1 issuer (`oauth.py`), DPAPI-encrypted client registry (`clients.py`), isolated HTTPS/proxy listener + subpath routing + embedded ngrok lifecycle (`tunnel.py`), and the authenticated public MCP self-check (`probe.py`).
- `remote.py`: optional operator-managed TLS RS256 JWT resource server with configurable `rate_limit` (`0` = unlimited default, `1–10000` req/min) and full request and auth-rejection logging.
- `mcp_server/`: dual stateful/stateless `StreamableHTTPSessionManager` (`server.py`, logging every session/RPC/tool call and outcome), scoped/forever/one-time approvals (`approvals.py`), 3-level filesystem tiers & Win32 handle checks (`permissions.py`, including `bridge.log` self-protection), CLI tier & rule evaluator (`cli_policy.py`), tool dispatch (`tools.py`), Named-Pipe UAC helper (`admin_helper.py` + `desktop.py`), and management API (`management.py`).
- `desktop/src/pages/`: `Overview`, `MCP` (`WebConnectors`), `Workspaces`, `Logs` (live `bridge.log` viewer, filter bar, JSON detail modal, auto-refresh, clear file), `Feedback`, and `Settings` (service lifecycle, UAC mode, backups, SQLite audit summary).

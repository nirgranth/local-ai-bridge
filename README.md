# Local AI Bridge

Connect **any web or desktop AI client** (**Gemini**, **Claude**, **ChatGPT**, **Perplexity**, **VS Code**, or custom OAuth MCP clients) to your Windows PC over MCP so AI assistants can read and edit local files, run PowerShell or optional persistent UAC admin commands, and automate browser tasks with granular, auditable permissions.

Repository: `https://github.com/nirgranth/local-ai-bridge`

## Quick start

1. Close older Local AI Bridge windows and any `lab serve` process.
2. Run the desktop app (`npm.cmd run tauri dev` from `desktop/`, or a built package), or run `uv run --locked lab serve` for backend-only use.
3. Verify the local management service responds with `status: ok` on port `8787` (`/health`).

State is stored in `%LOCALAPPDATA%\LocalAIBridge\bridge.sqlite3` using `backend/src/local_ai_bridge/schema.sql`, and structured activity logs (MCP calls, tool inputs/outcomes, auth/OAuth rejections, tunnel events, and admin actions with secret redaction and configurable rollover — no limit by default) are written to `%LOCALAPPDATA%\LocalAIBridge\bridge.log`. Desktop preferences are in `%APPDATA%\app.localaibridge.desktop\settings.json`.

## Supported AI clients

Built-in OAuth 2.1 + PKCE (`S256`) redirect allowlist supports:

- **Google Gemini** (Connected Apps — `oauth-redirect*.googleusercontent.com`)
- **Anthropic Claude** (Web / Desktop MCP connectors — `claude.ai` & `claude.com`)
- **OpenAI ChatGPT / Platform** (MCP connectors — `chatgpt.com`, `chat.openai.com`, `platform.openai.com`)
- **Perplexity** & **VS Code** (`perplexity.ai`, `vscode.dev`)
- **Custom AI clients**: add any HTTPS callback URL under **Tunnel settings → Extra OAuth redirect URIs**

## Connect an AI client

1. Create a folder in **Workspaces → Add folder** (or enable **User files** under Full PC tiers for fixed drives).
2. In **MCP connections → Add AI account**, enter a label (e.g., `Claude`, `ChatGPT`, `Gemini`), choose file tier levels (`none` / `read` / `read_write`), CLI tiers (`none` / `read_only` / `scoped` / `full`), and approval modes (`deny` / `ask` / `allow_forever`).
3. Open **MCP connections → Tunnel settings**:
   - **I run my own proxy** (Tailscale Funnel, named Cloudflare Tunnel, self-run ngrok, etc.): binds `127.0.0.1:8788` (configurable `1024–65535`, never `8787`).
     - **Root mount:** forward the entire HTTPS hostname (`/*`) to port `8788` with `Host` and `X-Forwarded-Proto: https` preserved.
     - **Subpath mount (optional, e.g. `/apps/8788`):** set **Subpath** in Tunnel settings so multiple services can share port `443`. Forward the subpath and its two RFC 9728 / RFC 8414 scoped discovery routes (`/.well-known/oauth-protected-resource<subpath>` and `/.well-known/oauth-authorization-server<subpath>`) to port `8788` — the UI generates the exact `tailscale funnel` commands automatically.
   - **Let Local AI Bridge run ngrok when I start sharing**: binds an ephemeral loopback port and connects the embedded ngrok SDK to your assigned Dev Domain.
   - **MCP rate limit per minute**: defaults to `0` (unlimited) so multi-step agent sessions aren't throttled, or set a custom per-minute cap (`1–10000`). The activity log is also unlimited by default. While you share publicly with an unlimited log, anyone who finds your address can [fill your disk with rejected requests](docs/SECURITY.md#disk-growth-while-sharing).
4. Click **Check proxy and start sharing**. Local AI Bridge runs a full end-to-end public MCP verification (`401` challenge → OAuth metadata → authenticated `initialize` → `notifications/initialized` → `tools/list` → session teardown) using a non-executing ephemeral probe token and reports the exact failing step if anything is misconfigured. If this PC resolves the hostname to a private address, as Tailscale MagicDNS does for a Funnel hostname, the check looks up the public address over DNS-over-HTTPS and tests that instead.
5. Click **Setup details**, paste the **Server URL** (`https://<domain>[<subpath>]/mcp`), **Client ID**, and **Client Secret** into your AI client, then enter the 10-minute one-time pairing code on the consent page.

## Permissions, Active Grants, CLI rules & UAC

- **Grant scopes:** Every restricted category (`write`, `command`, `admin`, `browser`) supports `deny`, `ask` (`once`, `session` scoped to `mcp-session-id` or active sharing session, or `forever`), and `allow_forever`.
- **Active grants & one-time approvals panel:** Under **MCP connections**, inspect all active session grants (with per-category **Revoke** buttons) and unconsumed **Approve once** tickets (with **Cancel approval** buttons).
- **Tiered Full PC access:** `workspaces`, `user_files`, `system`, `ssh_secrets`, `browser_data`, and `databases` each support `none`, `read`, or `read_write`. Standalone sensitive tiers work on matching paths under user directories even while `user_files` is `none`; unrelated user files and the bridge's own `data_dir` (`bridge.sqlite3`, `bridge.log`, `bridge.log.tmp`, `admin.dpapi`, `admin-helper.dpapi`) always stay protected.
- **CLI tiers & rules:** Normal PowerShell and Elevated Admin CLI support `none`, `read_only`, `scoped`, and `full`. Per-account `deny` rules are enforced across **all** CLI tiers, including `full`. The default deny rules are guards against common accidents, not a security boundary. See [what each tier and rule allows](docs/MCP.md#cli-tiers-rules--dual-mode-uac).
- **Persistent UAC:** Choose **Portable / Session mode** (elevated Named-Pipe helper with parent PID verification) or **Installed Service/Task mode** (`Highest` Scheduled Task pointing to a non-user-writable `Program Files` binary).

See [MCP details](docs/MCP.md), [API reference](docs/API.md), [Architecture](docs/ARCHITECTURE.md), [Security](docs/SECURITY.md), and [Remote deployment](docs/REMOTE.md).

## Build & verify

From 64-bit PowerShell in the repository root on Windows 10/11 x64:

```powershell
git pull
.\scripts\build.ps1
```

For day-to-day developer verification without packaging:

```powershell
uv sync --locked
uv run --locked ruff check backend scripts
uv run --locked ruff format --check backend scripts
uv run --locked pytest -v --tb=short -W error
npm.cmd run --prefix desktop build
npm.cmd test --prefix desktop
```


## License

Local AI Bridge is source-available software distributed
under a proprietary non-commercial license.

Personal and non-commercial use is permitted under
the terms described in [LICENSE.md](LICENSE.md).

Commercial use, redistribution for commercial purposes,
and commercial integration require separate written
permission from the copyright holder.

For commercial licensing inquiries, please contact
the project owner.

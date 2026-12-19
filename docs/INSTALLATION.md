# Windows development setup and troubleshooting

For the desktop installer or a one-command build from scratch (`.\scripts\build.ps1`), follow [the release instructions](RELEASE.md). These instructions are for source checkouts. Install uv using `winget install --id=astral-sh.uv -e` if missing. Reopen PowerShell. Use `uv python install 3.14` if no 3.14 runtime is available.

Use Windows 10 or 11 x64 with a normal interactive user profile. Run the [README commands](../README.md) in PowerShell. The pinned interpreter is CPython 3.14. Internet access may be required to install uv, Python and locked dependencies. The service and automated tests work locally after setup.

## Verify the environment

```powershell
Set-Location 'C:\path\to\local-ai-bridge'
uv python list --only-installed
uv sync --locked
uv run --locked python -c "import sys; print(sys.version); print(sys.executable); print(sys.base_prefix)"
```

The executable should be in `.venv\Scripts`. The base prefix identifies the actual 3.14 installation. Windows launcher aliases can point to that same installation. Prefer the commands above even if `python` opens the Store. If uv is unavailable and WinGet is missing, use the [official installation instructions](https://docs.astral.sh/uv/getting-started/installation/). A warning about falling back to copying across drives is harmless if sync succeeds. [Locked sync](https://docs.astral.sh/uv/concepts/projects/sync/) checks the supplied dependency resolution.

## Settings

The defaults work without configuration. To override them, stop the server, run `Copy-Item .env.example .env` once if `.env` does not already exist, edit it, then restart. Environment variables in each shell override values in the file. Run commands in the same folder as that file. Do not put secrets in it.

| Variable | Default | Accepted values |
| --- | --- | --- |
| `LAB_PORT` | `8787` | 1–65535. Choose an unused port. |
| `LAB_DATA_DIR` | `%LOCALAPPDATA%\LocalAIBridge` | Absolute local path under your private user profile. Use a literal path in the file. |
| `LAB_REQUESTS_PER_MINUTE` | `120` | 1–10000 across this process. Requests with the admin token and all other requests, including `/health` and rejected ones, are counted separately, so local programs without the token cannot lock you out of the dashboard. |
| `LAB_HOST` | `127.0.0.1` | Fixed. Other values fail validation. |
| `LAB_MCP_TLS_CONFIG` | unset | Advanced only. Private [remote MCP configuration](REMOTE.md) path. Leave unset for local use. |

A different data folder selects a different database and admin identity. The smoke script uses the same settings as the server. Adjust manual example URLs if the port changes.

## Recovery

| Symptom | Action |
| --- | --- |
| Port in use or WinError 10048 | Check `Get-NetTCPConnection -LocalPort 8787 -State Listen`. Stop your existing Local AI Bridge instance or change `LAB_PORT` in `.env`. |
| 401 on management | Expected without a token. Run the smoke test or recreate the header in [API.md](API.md) using the same login and data directory. |
| Missing admin.dpapi | Wait for successful startup. Check that both windows use the same settings. |
| Cannot decrypt admin.dpapi | Check the Windows login and machine. If the file is unusable, follow the rotation steps below. |
| 429 | Wait for the number of seconds in the `Retry-After` header. |
| Database unavailable | Check disk space, write permissions and other processes holding a lock. Avoid shared and synced folders. |
| Database schema missing | Reinstall or restore the packaged `schema.sql` alongside the service. |

## Rotation, backup and removal

1. Stop every Local AI Bridge process using the data folder. The running process keeps its token in memory.
2. To replace an exposed or unusable token, run `uv run --locked lab rotate-token`. Start the service again and recreate any client headers. Rotation leaves profiles intact.
3. For a manual backup while stopped, copy `bridge.sqlite3` to private storage. For a restore, keep a separate copy of the existing database and restore only a trusted database matching the current schema while stopped. A new installation can generate its own token.
4. The development checkout installs no Windows service or startup task. Remove it and its `.venv` only when no longer needed. The separate data folder contains encrypted credentials, client grants, backups and audit history. See [release instructions](RELEASE.md) for desktop removal and restore precautions.

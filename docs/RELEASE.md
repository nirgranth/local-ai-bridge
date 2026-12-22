# Windows desktop release

## Run the portable EXE

Double-click `Local AI Bridge_0.1.5_x64-portable.exe` from the `dist` folder of [your own build](#build-from-a-clean-checkout) on Windows x64 with WebView2 installed. No setup wizard, administrator privileges, separate Python installation or manual extraction are needed. The launcher expands the desktop and its Python service under the current user's temporary directory, waits for the app to exit, then removes that directory on normal shutdown. A forced exit may leave temporary files. Web MCP can use a user-managed proxy or the bundled ngrok SDK.

Portable and installed builds share the same local data and settings described below. Close one before opening the other. Replacing or deleting the portable EXE leaves saved accounts, keys and workspaces in the Windows profile. Moving the EXE to a different PC does not transfer the credentials. Use **Settings → Apps** separately if you previously installed Local AI Bridge and want to remove that installation.

## Install and operate

Run `Local AI Bridge_0.1.5_x64-setup.exe` from the same `dist` folder on Windows 10 or 11. Built files are not stored in the repository. The service, Python runtime and Playwright driver ship with the desktop. Browser actions require an installed Chrome or Edge browser. [Tauri's Windows installer](https://v2.tauri.app/distribute/windows-installer/) can fetch Microsoft WebView2 if it is missing. A network connection may be necessary for that step.

1. Obtain the installer from a trusted build and compare its SHA-256 hash with the build output. The local development installer is unsigned.
2. Run setup and choose either **Current user** or **All users** (`Program Files`; requires administrator approval). Close any existing Local AI Bridge desktop and CLI instances that share the same data folder first. Installing per-machine under `Program Files` enables the zero-UAC Scheduled Task mode in **Settings**.
3. Start Local AI Bridge. Unless disabled in Settings, the app starts the service on `127.0.0.1:8787`. Check the dashboard status and run the following in PowerShell, substituting the configured port.

   ~~~powershell
   Invoke-RestMethod 'http://127.0.0.1:8787/health'
   ~~~

4. Use Settings to change the port or startup preference. A running service restarts on port changes. A port conflict leaves the other process untouched. Pick a free port and start the service again. Update client URLs after changing ports.
5. Keep the desktop open while clients use the service. Closing the app stops its child. Startup means opening the desktop application. Local AI Bridge registers no logon task or Windows service.

The desktop uses its own settings file under `%APPDATA%\app.localaibridge.desktop\settings.json`. The service receives the chosen port directly and ignores `.env`. Set `LAB_DATA_DIR`, `LAB_REQUESTS_PER_MINUTE` or the optional `LAB_MCP_TLS_CONFIG` in the process environment before launch if needed. The TLS configuration applies only to external OAuth deployments. Configure a stable hostname under MCP connections → Tunnel settings. Keep the dashboard on loopback.

### Back up and remove

Create a backup in the dashboard when preserving local state. Local AI Bridge uses a single clean SQLite schema (`schema.sql`) with no migration runner or backwards compatibility for older databases. The default service directory is `%LOCALAPPDATA%\LocalAIBridge`. Protect the database, activity log (`bridge.log`), encrypted tokens (`admin.dpapi`, `admin-helper.dpapi`), and `backups` subfolder with your Windows account permissions. Backups contain workspace grants and credential records. Restoring an old backup can reactivate previously revoked access. Stop all Local AI Bridge instances, preserve a copy of the current database, restore a trusted backup to `bridge.sqlite3`, and review clients and permissions before reconnecting. DPAPI-protected credentials require the original Windows profile and machine.

To remove the application, close it and use **Settings → Apps → Local AI Bridge → Uninstall**. The service data directory is independent of the application. Retain it for upgrades, or remove it separately only when you intend to erase the stored profiles and backups. Check for a custom `LAB_DATA_DIR` before removal. WebView2 can be shared with other applications.

## Build from a clean checkout

Use 64-bit PowerShell on Windows x64. Install [uv](https://docs.astral.sh/uv/getting-started/installation/), CPython 3.14, Node.js with npm, and the [Tauri Windows prerequisites](https://v2.tauri.app/start/prerequisites/), including WebView2, Visual Studio C++ Build Tools with Windows SDK, and the Rust stable `x86_64-pc-windows-msvc` toolchain. Packaging also requires [7-Zip](https://www.7-zip.org/), which unpacks the finished installers to check them for private paths. The first build requires network access for dependencies and the NSIS toolchain. Run under a normal interactive login for DPAPI.

From the repository root, run the following (after `git pull` for updates):

~~~powershell
.\scripts\build.ps1
~~~

`scripts\build.ps1` ensures Python 3.14 is available via `uv`, runs `uv sync --locked` and `npm.cmd ci --prefix desktop`, normalizes `TEMP`/`TMP` under `%LOCALAPPDATA%\Temp` if redirected, runs `ruff check`, `ruff format --check`, `pytest -v --tb=short -W error`, `npm.cmd run --prefix desktop build`, and Playwright tests, then runs `.\scripts\pack.ps1`. Pass `-SkipTests` to skip lint/tests, `-PortableOnly` to build only the portable EXE, or `-BackendOnly` to build only `lab-service.exe`.

The script creates an isolated Python packaging environment under `desktop\src-tauri\build`, uses [PyInstaller one-directory mode](https://pyinstaller.org/en/stable/usage.html) to include the service and `schema.sql`, and runs the frozen-service smoke and lifecycle tests. It then builds the React UI, Rust executable and NSIS installer using the release [resource mapping](https://v2.tauri.app/develop/resources/) in `desktop\src-tauri\installer.json`. Rust source paths are remapped to neutral names, and existing `CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS` or `CARGO_BUILD_RUSTFLAGS` values are kept. Flags from a Cargo `config.toml` are not, because Cargo ignores them once the environment sets any. Packaging ends with `scripts\check_private_paths.py`, which fails if the desktop executable, its frontend files, the unpacked service or either installer contains your username, computer name, profile path or checkout path. It unpacks the installer payloads with 7-Zip, and packaging stops at the start if 7-Zip is missing. Use the script for distributable builds. Bare Tauri builds omit the service resource mapping.

Find the portable executable, installer and `SHA256SUMS.txt` under `dist\` in the repository root. Tauri's original installer output is under `desktop\src-tauri\target\release\bundle\nsis\`.

- `.\scripts\pack.ps1 -PortableOnly` builds the standalone EXE without producing a setup program. It uses NSIS from the local Tauri cache or `makensis.exe` on PATH.
- `.\scripts\portable.ps1` repackages an existing release desktop and matching frozen service. The NSIS launcher is defined in `scripts\portable.nsi`.
- `.\scripts\pack.ps1 -BackendOnly` freezes and exercises only the service and its native lifecycle controls.

### Test coverage and release checks

- The smoke test uses temporary data and a temporary workspace. It checks health, management route validation, disabled route rejection, workspace creation, Web MCP client + tunnel configuration + setup details, UAC portable status, backup creation, restart persistence, and graceful shutdown. No AI account or external tunnel connection is required.
- The Rust tests cover desktop preferences, port collisions, starting, stopping, restarting and changing ports against the frozen executable.
- For UI development, run `npm.cmd run tauri dev` in `desktop` after `uv sync --locked` and `npm.cmd ci --prefix desktop` at the root. Only run dev mode with the trusted local Vite server. The dev host uses the root `.venv`. The release uses embedded frontend assets.
- Before public distribution, sign the release and verify installation, first launch, folder selection, service control, upgrades, data retention and uninstall on clean Windows 10 and 11 x64 machines. Building and inspecting an installer does not exercise those paths.

## Native command boundary

A local Tauri capability grants only the main window `service_status`, `start_service`, `stop_service`, `restart_service`, `configure_service`, `pick_folder` and `request`. The folder picker returns a path. Only the backend can register a workspace or grant a client access.

The desktop starts its own service and waits for a ready message after the listener and database initialize. Requests use inherited pipes with one JSON request and reply at a time. The child accepts management paths below `/api/v1/` plus `/health`, with a fixed method list. Its HTTPX ASGI transport calls FastAPI in process and supplies the current administrator token. The webview receives no administrator token, cannot supply arbitrary headers and cannot request an external URL. An unrelated process listening on the selected port receives no dashboard traffic. CSP and capability rules are in `desktop/src-tauri`.

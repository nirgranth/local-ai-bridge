# Local AI Bridge desktop

The React and TypeScript dashboard lives in `src`. The native Tauri host in `src-tauri` controls the Python service. Start from the [root setup guide](../README.md) and [Windows build guide](../docs/RELEASE.md), or run `.\scripts\build.ps1` from the repository root for a full from-scratch build. Development uses the project virtual environment. Distribution packages a private Python runtime.

Run `npm.cmd ci`, `npm.cmd run build` and `npm.cmd test` from this folder. Playwright uses its installed Chromium or an existing headless Chromium executable selected through `LAB_TEST_CHROMIUM`. Browser tests drive the dashboard against a real backend process. Use `npm.cmd run tauri dev` for the real native bridge.

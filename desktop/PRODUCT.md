# Local AI Bridge

Windows operators use this desktop app to connect multiple AI web accounts (Gemini, Claude, ChatGPT, and custom MCP clients) and external OAuth MCP clients with tiered access to local workspaces, fixed drives, PowerShell, elevated UAC commands, and isolated browser tasks. An operator must be able to review pending actions, inspect and clear the live activity log (`bridge.log`), triage submitted feature requests and bug reports, set file tiers and CLI rules, control tunnel sharing, and verify UAC mode.

## Platform

A local web interface inside a Windows 10/11 Tauri WebView. The main window starts at 1240 × 820 and can shrink to 940 × 620.

## Stack

React and TypeScript with Vite. Tauri handles all management requests over inherited pipes. Keep admin credentials outside the renderer. Keep OAuth client credentials visible only during setup.

## Design assumptions

Operators work alongside editors or terminals and often use a keyboard. Prioritize clear labels, real service/tunnel/UAC state, and compact controls with visible focus indicators.

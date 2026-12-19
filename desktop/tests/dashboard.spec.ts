import { expect, test } from "@playwright/test"
import { existsSync, readFileSync } from "node:fs"
import { parse } from "node:path"
import { LiveBackend, createTempDir, freePort } from "./liveBackend"

interface RpcResult {
  result?: {content?: {text: string}[]}
}

function parseToolJson<T>(rpc: unknown): T {
  const text = (rpc as RpcResult).result?.content?.[0]?.text
  if (!text) throw new Error("Missing MCP tool text result")
  return JSON.parse(text) as T
}

test("tiered file access, scoped CLI rules and session approval", async ({page}) => {
  const backend = new LiveBackend({prefix: "lab-tier-e2e-"})
  const projectDir = backend.trackTempDir(createTempDir("lab-proj-"))
  const noteDir = backend.trackTempDir(createTempDir("lab-fullpc-"))
  try {
    await backend.start(0)
    await backend.expose(page)
    await page.goto("/")

    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    await expect(page.getByRole("button", {name: "Accounts"})).toHaveCount(0)
    await expect(page.getByRole("button", {name: "Applications"})).toHaveCount(0)

    await click("Workspaces")
    await click("Add folder")
    await page.getByLabel("Local project folder").fill(projectDir)
    await click("Add workspace")
    await expect(page.getByText("Read only", {exact: true})).toBeVisible()

    await click("Edit permissions")
    await page.getByLabel("Allow requests for changes and commands").check()
    await click("Save permissions")
    await expect(page.getByText("Changes by approval", {exact: true})).toBeVisible()

    await click("MCP connections")
    await click("Add AI account")
    await page.getByLabel("Account label").fill("FullPCUser")
    await page.getByLabel("User files (fixed drives)").selectOption("read")
    await page.getByLabel("Normal PowerShell CLI tier").selectOption("scoped")
    await click("Add CLI rule")
    await page.getByLabel("Rule pattern 4").fill("git status")
    await click("Create connection")
    await click("Done")
    await expect(page.getByText(/User files: read/)).toBeVisible()
    await expect(page.getByText(/CLI: scoped/)).toBeVisible()

    await click("Tool access")
    await page.getByLabel("System dirs (Windows, Program Files)").selectOption("read")
    await page.getByLabel("Elevated Admin UAC CLI tier").selectOption("full")
    await expect(page.getByLabel("Admin CLI approval")).toHaveValue("ask")
    await page.getByLabel("Admin CLI approval").selectOption("deny")
    await expect(page.getByLabel("Elevated Admin UAC CLI tier")).toHaveValue("none")
    await expect(page.getByLabel("Admin CLI approval")).toHaveCount(0)
    await page.getByLabel("Normal CLI approval").selectOption("deny")
    await expect(page.getByLabel("Normal PowerShell CLI tier")).toHaveValue("none")
    await expect(page.getByLabel("Normal CLI approval")).toHaveCount(0)
    await page.getByLabel("Normal PowerShell CLI tier").selectOption("scoped")
    await expect(page.getByLabel("Normal CLI approval")).toHaveValue("ask")
    await click("Save tool access")
    await expect(page.getByText("Tool access saved.")).toBeVisible()
    await expect(page.getByText(/System: read/)).toBeVisible()
    await expect(page.getByText(/Admin CLI:/)).toHaveCount(0)

    const workspaces = await backend.request<{id: string; root: string}[]>("GET", "/api/v1/workspaces")
    const workspaceId = workspaces[0].id
    const remote = await backend.request<{id: string}>("POST", "/api/v1/mcp/remote-identities", {
      label: "LiveRemote",
      workspace_ids: [workspaceId],
      tier_workspaces: "read_write",
      tier_user_files: "read_write",
      write_mode: "ask",
    })
    const tls = backend.setupRemoteTls(remote.id)
    await backend.restart(backend.host.port)

    const [listed] = backend.callRemoteMcp(tls, [{name: "list_workspaces", arguments: {}}])
    const mcpWorkspaces = parseToolJson<{workspaces: {id: string; name: string; full_pc: boolean}[]}>(
      listed,
    ).workspaces
    const driveRoot = parse(noteDir).root.toUpperCase()
    const driveEntry = mcpWorkspaces.find(w => w.full_pc && w.name.toUpperCase() === driveRoot)
    expect(driveEntry).toBeTruthy()
    const noteRel = (noteDir.slice(driveRoot.length) + "\\note.txt").replace(/\\/g, "/")

    const callResults = backend.callRemoteMcp(tls, [
      {
        name: "write_file",
        arguments: {workspace_id: workspaceId, path: "test.txt", content: "<script>proposed text</script>"},
      },
      {
        name: "write_file",
        arguments: {workspace_id: driveEntry!.id, path: noteRel, content: "hi"},
      },
    ])
    expect(parseToolJson<{status: string}>(callResults[0]).status).toBe("pending")
    expect(parseToolJson<{status: string}>(callResults[1]).status).toBe("pending")

    await page.reload()
    await click("MCP connections")

    await page.locator("article", {hasText: "test.txt"}).getByRole("button", {name: "Review request", exact: true}).click()
    await expect(page.getByRole("dialog").locator("pre")).toHaveText("<script>proposed text</script>")
    await click("Allow for session")
    await expect(page.getByText("Session: write").first()).toBeVisible()
    await expect(page.getByRole("button", {name: "Revoke write", exact: true})).toBeVisible()

    await page.locator("article", {hasText: "note.txt"}).getByRole("button", {name: "Review request", exact: true}).click()
    await expect(page.getByRole("dialog")).toContainText(`Full PC (${driveRoot})`)
    await expect(page.getByRole("dialog")).not.toContainText(driveEntry!.id)
    await click("Approve once")
    await expect(page.getByText("No requests awaiting review.")).toBeVisible()
    await expect(page.getByText("Approved once")).toBeVisible()

    await click("Cancel approval")
    await expect(page.getByText("Approved once")).toHaveCount(0)
    await click("Revoke write")
    await expect(page.getByText("Session: write")).toHaveCount(0)

    const logText = backend.readLogFile()
    expect(logText).toContain("tool.write_file")
    expect(logText).toContain("approval.write_file")
    expect(logText).toContain("approval.cancel")
    expect(logText).toContain("session_grants.revoke")
  } finally {
    await backend.cleanup()
  }
})

test("Web MCP requires a pair and explicit sharing", async ({page, context}, testInfo) => {
  let createdSecret = ""
  let createdClientId = ""
  const backend = new LiveBackend({
    prefix: "lab-web-e2e-",
    onReply: (method, path, result) => {
      if (method === "POST" && path === "/api/v1/web-mcp/clients" && result && typeof result === "object") {
        const pair = result as {client_id?: string; client_secret?: string}
        if (pair.client_id) createdClientId = pair.client_id
        if (pair.client_secret) createdSecret = pair.client_secret
      }
    },
  })
  const projectDir = backend.trackTempDir(createTempDir("lab-web-proj-"))
  const proxyPort = await freePort()
  const testHost = ["device", "tailnet", "ts", "net"].join(".")
  const subpath = "/apps/8788"
  const expectedEndpoint = ["https", "://", testHost, subpath, "/mcp"].join("")
  try {
    await backend.start(0)
    await backend.expose(page)
    await context.grantPermissions(["clipboard-read", "clipboard-write"])
    await page.goto("/")

    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    const dialog = page.getByRole("dialog")

    await click("Connect AI client")
    await click("Tunnel settings")
    await page.getByLabel("Public HTTPS domain").fill(testHost)
    await expect(dialog).toContainText("tailscale funnel 8788")
    await page.getByLabel("Subpath (optional)").fill(subpath)
    await expect(dialog).toContainText(`--set-path=${subpath}`)
    await expect(dialog).toContainText(`--set-path=/.well-known/oauth-protected-resource${subpath}`)
    await page.getByLabel("Dedicated local MCP port").fill(String(proxyPort))
    await click("Save tunnel settings")
    await expect(page.getByText("Sharing off")).toBeVisible()
    await expect(page.getByText(expectedEndpoint)).toBeVisible()

    await click("Workspaces")
    await click("Add folder")
    await page.getByLabel("Local project folder").fill(projectDir)
    await click("Add workspace")
    await expect(page.getByText(projectDir)).toBeVisible()

    await click("MCP connections")
    await click("Add AI account")
    await page.getByLabel("Account label").fill("Personal")
    await page.getByRole("checkbox").first().check()
    await click("Create connection")
    await expect(dialog.getByText("Connect Personal")).toBeVisible()
    expect(createdClientId).toMatch(/^ai-/)
    expect(createdSecret.length).toBeGreaterThanOrEqual(32)
    await expect(dialog).toContainText(createdClientId)
    await expect(dialog).not.toContainText(createdSecret)
    await page.screenshot({path: testInfo.outputPath("setup.png")})
    await click("Copy Client Secret")
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(createdSecret)
    await click("Done")

    await click("Check proxy and start sharing")
    await expect(page.getByText(/Public MCP check failed/)).toBeVisible({timeout: 25000})
    await expect(page.getByText("Sharing off")).toBeVisible()

    await click("Rotate credentials")
    await page.getByLabel("Use my own credentials").check()
    await page.getByLabel("Client ID", {exact: true}).fill("personal-1")
    await click("Replace credentials")
    await expect(page.getByLabel("Client Secret", {exact: true})).toBeVisible()
    await page.getByLabel("Client Secret", {exact: true}).fill("s".repeat(40))
    await click("Replace credentials")
    await expect(dialog).toContainText("personal-1")
    await expect(dialog).not.toContainText("s".repeat(40))
    await click("Done")

    await click("Revoke")
    await click("Revoke connection")
    await expect(page.getByText("Personal", {exact: true})).toHaveCount(0)

    const logText = backend.readLogFile()
    expect(logText).toContain("web_mcp.endpoint")
    expect(logText).toContain("tunnel.probe_failed")
    expect(logText).toContain("web_mcp.rotate")
    expect(logText).toContain("client.revoke")
    expect(logText).not.toContain(createdSecret)
    expect(logText).not.toContain("s".repeat(40))
  } finally {
    await backend.cleanup()
  }
})

test("service lifecycle, UAC settings, diagnostics and overview sizes", async ({page}, testInfo) => {
  const backend = new LiveBackend({prefix: "lab-life-e2e-"})
  const nextPort = await freePort()
  try {
    await backend.start(0)
    await backend.expose(page)
    await page.goto("/")

    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    await expect(page.getByText("Service running")).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    await page.screenshot({path: testInfo.outputPath("overview.png")})
    await page.setViewportSize({width: 940, height: 620})
    await page.screenshot({path: testInfo.outputPath("minimum.png")})
    for (const p of ["Overview", "MCP connections", "Workspaces", "Logs", "Feedback", "Settings"]) {
      await click(p)
      expect(await page.locator("main").evaluate(el => el.scrollWidth === el.clientWidth)).toBe(true)
    }

    await expect(page.getByText("Portable / Session (1 UAC prompt per launch)")).toBeVisible()
    await expect(page.getByText("Helper stopped", {exact: true})).toBeVisible()

    await click("Create backup")
    await expect(page.getByText("Backup verified.")).toBeVisible()
    await expect(page.getByText(/bridge-.*\.sqlite3/)).toBeVisible()
    await expect(page.getByText("mcp.backup.create")).toBeVisible()

    await click("Stop")
    await click("Stop service")
    await expect(page.getByText("Stopped", {exact: true}).first()).toBeVisible()
    await page.getByLabel("Local port").fill(String(nextPort))
    await click("Save settings")
    const savedSettings = JSON.parse(readFileSync(backend.settingsPath, "utf8")) as {
      port: number
      autoStart: boolean
    }
    expect(savedSettings.port).toBe(nextPort)

    await click("Start service")
    await expect(page.getByText("Service running")).toBeVisible()
    await click("Overview")
    await expect(page.getByText(`127.0.0.1:${nextPort}`)).toBeVisible()
    expect(existsSync(backend.settingsPath)).toBe(true)
  } finally {
    await backend.cleanup()
  }
})

test("feedback tab lists, filters, updates status, and deletes submissions", async ({page}) => {
  const backend = new LiveBackend({prefix: "lab-fb-e2e-"})
  const projectDir = backend.trackTempDir(createTempDir("lab-fb-proj-"))
  try {
    await backend.start(0)
    const ws = await backend.request<{id: string}>("POST", "/api/v1/workspaces", {
      root: projectDir,
      read_only: true,
    })
    const remote = await backend.request<{id: string}>("POST", "/api/v1/mcp/remote-identities", {
      label: "FeedbackClient",
      workspace_ids: [ws.id],
    })
    const tls = backend.setupRemoteTls(remote.id)
    await backend.restart(backend.host.port)

    const results = backend.callRemoteMcp(tls, [
      {
        name: "report_bug",
        arguments: {
          title: "Pipe timeout on restart",
          description: "<script>alert(1)</script> during restart",
          details: "1. Start service\n2. Restart immediately",
          severity: "high",
          category: "uac",
        },
      },
      {
        name: "request_feature",
        arguments: {
          title: "Export audit CSV",
          description: "Allow downloading audit events as CSV.",
          priority: "medium",
          category: "desktop",
        },
      },
    ])
    expect(parseToolJson<{status: string}>(results[0]).status).toBe("submitted")
    expect(parseToolJson<{status: string}>(results[1]).status).toBe("submitted")

    await backend.expose(page)
    await page.goto("/")
    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    await click("Feedback")
    await expect(page.getByText("Submissions (2)")).toBeVisible()
    await expect(page.getByText("Pipe timeout on restart")).toBeVisible()
    await expect(page.getByText("Export audit CSV")).toBeVisible()

    await page.getByLabel("Filter by type").selectOption("bug")
    await expect(page.getByText("Submissions (1)")).toBeVisible()
    await expect(page.getByText("Export audit CSV")).toHaveCount(0)

    await click("View details")
    const dialog = page.getByRole("dialog")
    await expect(dialog.locator("pre").first()).toHaveText("<script>alert(1)</script> during restart")
    await expect(dialog).toContainText("1. Start service")
    await click("Mark resolved")
    await expect(page.getByText("Marked resolved.")).toBeVisible()
    await dialog.getByRole("button", {name: "Close"}).click()

    await page.getByLabel("Filter by type").selectOption("all")
    await page.getByLabel("Filter by status").selectOption("resolved")
    await expect(page.getByText("Submissions (1)")).toBeVisible()
    await expect(page.getByText("Pipe timeout on restart")).toBeVisible()

    await click("View details")
    await click("Delete")
    await click("Delete item")
    await expect(page.getByText("No feedback items match the current filter.")).toBeVisible()

    await page.reload()
    await click("Feedback")
    await expect(page.getByText("Submissions (1)")).toBeVisible()
    await expect(page.getByText("Export audit CSV")).toBeVisible()
    await expect(page.getByText("Pipe timeout on restart")).toHaveCount(0)
  } finally {
    await backend.cleanup()
  }
})

test("adding default guards never drops the owner's rules", async ({page}) => {
  const backend = new LiveBackend({prefix: "lab-guards-e2e-"})
  const own = Array.from({length: 98}, (_, i) => ({
    effect: "deny", target: "both", match_type: "exact", pattern: `owner rule ${i}`,
  }))
  const savedPatterns = async () => {
    const [client] = await backend.request<{cli_rules: {pattern: string}[]}[]>("GET", "/api/v1/mcp/clients")
    return client.cli_rules.map(rule => rule.pattern)
  }
  try {
    await backend.start(0)
    await backend.request("POST", "/api/v1/mcp/remote-identities", {label: "Guarded", workspace_ids: [], tier_user_files: "read", cli_rules: own})
    await backend.expose(page)
    await page.goto("/")
    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    await click("MCP connections")
    await click("Tool access")
    await page.getByText("Scoped CLI rules (98)").click()
    await click("Add missing default guards")
    await expect(page.getByText(/Nothing was added\. Remove 1 rule first/)).toBeVisible()
    await expect(page.getByText("Scoped CLI rules (98)")).toBeVisible()
    await click("Save tool access")
    await expect(page.getByText("Tool access saved.")).toBeVisible()
    expect(await savedPatterns()).toEqual(own.map(rule => rule.pattern))

    await click("Tool access")
    await page.getByText("Scoped CLI rules (98)").click()
    await click("Remove rule 98")
    await click("Add missing default guards")
    await expect(page.getByText("Scoped CLI rules (100)")).toBeVisible()
    await expect(page.getByText(/Nothing was added/)).toHaveCount(0)
    await click("Save tool access")
    await expect(page.getByText("Tool access saved.")).toBeVisible()
    const patterns = await savedPatterns()
    expect(patterns).toHaveLength(100)
    expect(patterns.slice(3)).toEqual(own.slice(0, 97).map(rule => rule.pattern))
  } finally {
    await backend.cleanup()
  }
})

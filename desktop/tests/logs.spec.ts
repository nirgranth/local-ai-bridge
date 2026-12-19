import { expect, test } from "@playwright/test"
import { LiveBackend } from "./liveBackend"

test("logs tab displays, filters, inspects, and clears real bridge.log entries", async ({page}) => {
  const backend = new LiveBackend({prefix: "lab-logs-e2e-"})
  try {
    const host = await backend.start(0)
    expect(host.running).toBe(true)

    const unauth = await fetch(`http://127.0.0.1:${host.port}/api/v1/workspaces`, {
      headers: {Authorization: "Bearer invalid-e2e-probe"},
    })
    expect(unauth.status).toBe(401)

    await backend.expose(page)
    await page.goto("/")
    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    await click("Logs")
    await expect(page.getByText("management.unauthorized")).toBeVisible()
    await expect(page.getByText("service.start")).toBeVisible()
    await expect(page.getByText("invalid-e2e-probe")).toHaveCount(0)

    await page.getByLabel("Filter by category").selectOption("auth")
    await expect(page.getByText("management.unauthorized")).toBeVisible()
    await expect(page.getByText("service.start")).toHaveCount(0)

    await click("View")
    const dialog = page.getByRole("dialog")
    await expect(dialog).toContainText("management.unauthorized")
    await dialog.getByRole("button", {name: "Close"}).first().click()

    await page.setViewportSize({width: 940, height: 620})
    expect(await page.locator("main").evaluate(el => el.scrollWidth === el.clientWidth)).toBe(true)

    await page.getByLabel("Filter by category").selectOption("")
    await click("Clear logs")
    await click("Clear log file")
    await expect(page.getByText("No log entries yet.")).toBeVisible()
    await expect(page.getByText("0 total entries")).toBeVisible()
    expect(backend.readLogFile()).toBe("")

    // Verify default unlimited rollover and persistence of a custom MB limit across restart.
    await expect(page.getByText(/No rollover limit/)).toBeVisible()
    await click("Settings")
    await expect(page.getByLabel("Log rollover limit (MB, 0 = no limit)")).toHaveValue("0")
    await expect(page.getByText("No limit", {exact: true})).toBeVisible()
    await page.getByLabel("Log rollover limit (MB, 0 = no limit)").fill("25")
    await click("Save log limit")
    await expect(page.getByText("Activity log rollover set to 25 MB.")).toBeVisible()
    await expect(page.getByText("25 MB", {exact: true})).toBeVisible()

    await click("Logs")
    await expect(page.getByText(/Rollover at 25 MB/)).toBeVisible()

    await backend.restart(backend.host.port)
    await page.reload()
    await click("Settings")
    await expect(page.getByLabel("Log rollover limit (MB, 0 = no limit)")).toHaveValue("25")
    await page.getByLabel("Log rollover limit (MB, 0 = no limit)").fill("0")
    await click("Save log limit")
    await expect(page.getByText("Activity log rollover disabled (no limit).")).toBeVisible()
    await click("Logs")
    await expect(page.getByText(/No rollover limit/)).toBeVisible()
  } finally {
    await backend.cleanup()
  }
})

test("a failed load is shown as unavailable, never as zero", async ({page}) => {
  // Three requests load the dashboard. The service then refuses the page's own request.
  for (const {name, loaded, empty} of [
    {name: "Logs", loaded: "Log file", empty: /total entries|No rollover limit|No log entries/},
    {name: "MCP connections", loaded: "Pending approvals", empty: /No requests awaiting|No active session grants|\(0\)/},
    {name: "Feedback", loaded: "Submissions", empty: /No feedback items|\(0\)/},
  ]) {
    const backend = new LiveBackend({prefix: "lab-unavailable-e2e-"})
    backend.extraEnv.LAB_REQUESTS_PER_MINUTE = "3"
    const view = await page.context().newPage()
    try {
      await backend.start(0)
      await backend.expose(view)
      await view.goto("/")
      await view.getByRole("button", {name, exact: true}).click()
      await expect(view.getByText("Too many requests")).toBeVisible()
      await expect(view.getByText(loaded, {exact: true})).toBeVisible()
      await expect(view.getByText("Unavailable", {exact: true}).first()).toBeVisible()
      await expect(view.getByText(empty)).toHaveCount(0)
    } finally {
      await view.close()
      await backend.cleanup()
    }
  }
})

test("unlimited logging states its disk risk beside both settings", async ({page}) => {
  const backend = new LiveBackend({prefix: "lab-risk-e2e-"})
  try {
    await backend.start(0)
    await backend.expose(page)
    await page.goto("/")
    const click = (name: string) => page.getByRole("button", {name, exact: true}).click()
    await click("Settings")
    await expect(page.getByText(/strangers can fill this disk/)).toBeVisible()
    await click("MCP connections")
    await click("Tunnel settings")
    await expect(page.getByRole("dialog")).toContainText("strangers can fill this disk")
  } finally {
    await backend.cleanup()
  }
})

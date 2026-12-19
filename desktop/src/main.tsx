import { useCallback, useEffect, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { LayoutDashboard, Settings as Gear, FolderOpen, MessageSquare, ScrollText, Unplug, RefreshCw, Waypoints, X } from "lucide-react"
import "@fontsource-variable/manrope"
import "./styles.css"
import { Overview } from "./pages/Overview"
import { Settings } from "./pages/Settings"
import { Hub, message, readHost, request, service, type Run } from "./services/hub"
import { State } from "./components/UI"
import { Workspaces } from "./pages/Workspaces"
import { MCP } from "./pages/MCP"
import { Logs } from "./pages/Logs"
import { Feedback } from "./pages/Feedback"
import type { Host, Status, ToolClient, Workspace } from "./types"

const pages = {
  Overview: LayoutDashboard,
  "MCP connections": Unplug,
  Workspaces: FolderOpen,
  Logs: ScrollText,
  Feedback: MessageSquare,
  Settings: Gear
}
type Page = keyof typeof pages

async function load() {
  const [status, tools, workspaces] = await Promise.all([
    request<Status>("status"),
    request<ToolClient[]>("mcp/clients"),
    request<Workspace[]>("workspaces")
  ])
  return {status, tools, workspaces}
}

function Dashboard() {
  const [page, setPage] = useState<Page>("Overview")
  const [host, setHost] = useState<Host>()
  const [data, setData] = useState<Awaited<ReturnType<typeof load>>>()
  const [offline, setOffline] = useState("")
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [busy, setBusy] = useState(false)
  const version = useRef(0)
  const lock = useRef(false)

  const refresh = useCallback(async () => {
    const id = ++version.current
    try {
      const next = await readHost()
      if (id !== version.current) return
      setHost(next)
      const result = next.running ? await load() : undefined
      if (id !== version.current) return
      setData(result)
      setOffline(next.error ?? "")
    } catch (err) {
      if (id !== version.current) return
      setOffline(message(err))
      setData(undefined)
    }
  }, [])

  useEffect(() => {
    void refresh()
    const timer = setInterval(() => {
      if (!document.hidden && !lock.current) void refresh()
    }, 15000)
    return () => clearInterval(timer)
  }, [refresh])
  useEffect(() => {
    if (!notice) return
    const timer = setTimeout(() => setNotice(""), 4000)
    return () => clearTimeout(timer)
  }, [notice])

  function clear() {
    setNotice("")
    setError("")
  }
  const run: Run = async (operation, success) => {
    if (lock.current) return false
    lock.current = true
    ++version.current
    setBusy(true)
    clear()
    try {
      await operation()
      setNotice(success || "")
      return true
    } catch (err) {
      setError(message(err))
      return false
    } finally {
      await refresh()
      setBusy(false)
      lock.current = false
    }
  }
  function go(p: Page) {
    clear()
    setPage(p)
    document.querySelector("main")?.scrollTo(0,0)
  }

  return <Hub.Provider value={{run, busy, error, clear}}>
    <aside>
      <div className="brand"><Waypoints/>Local AI Bridge</div>
      <nav>{Object.entries(pages).map(([p, Icon]) =>
        <button key={p} className={p === "MCP connections" || p === "Settings" ? "separate" : ""} aria-current={p === page ? "page" : undefined}
          onClick={() => go(p as Page)} disabled={busy || (!data && p !== "Overview" && p !== "Settings")}><Icon/>{p}</button>
      )}</nav>
      <div className="host">
        <State tone={data ? "good" : offline ? "bad" : "off"}>
          {data ? "Service running" : offline ? "Unavailable" : host ? "Stopped" : "Connecting"}
        </State>
        {host && <code>127.0.0.1:{host.port}</code>}
        <button onClick={() => run(() => Promise.resolve())} disabled={busy}>
          <RefreshCw className={busy ? "spin" : ""}/>{busy ? "Working…" : "Refresh"}
        </button>
      </div>
    </aside>
    <main aria-busy={busy}><div className="content">
      {!!data?.status.pending_approvals && page!=="MCP connections" && <div className="notice split">
        {data.status.pending_approvals} pending tool requests
        <button onClick={() => go("MCP connections")}>Review</button>
      </div>}
      {(notice || error) && <div role={error ? "alert" : "status"} className={error ? "alert split" : "notice split"}>
        {error || notice}<button className="plain" aria-label="Dismiss" onClick={clear}><X/></button>
      </div>}
      {data && host && page === "Overview" && <Overview {...data} go={go}/>}
      {host && page === "Settings" && <Settings host={host} status={data?.status} offline={offline}/>}
      {data && page === "Workspaces" && <Workspaces {...data}/>}
      {data && page === "Logs" && <Logs tools={data.tools} status={data.status}/>}
      {data && page === "Feedback" && <Feedback tools={data.tools} status={data.status}/>}
      {data && host && page === "MCP connections" && <MCP {...data} base={`http://127.0.0.1:${host.port}`}/>}
      {!data && (!host || page !== "Settings") && <section className="empty">
        <h2>{offline ? "Service unavailable" : host ? "Local service stopped" : "Connecting to Local AI Bridge…"}</h2>
        {offline && <p>{offline}</p>}
        {host && <button disabled={busy} className="primary" onClick={() => run(() => service(host.running ? "restart" : "start"))}>
          {host.running ? "Restart service" : "Start service"}
        </button>}
      </section>}
    </div></main>
  </Hub.Provider>
}

createRoot(document.getElementById("root")!).render(<Dashboard/>)

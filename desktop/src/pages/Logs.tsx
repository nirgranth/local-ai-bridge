import { useCallback, useEffect, useState } from "react"
import { RefreshCw, Trash2 } from "lucide-react"
import type { LogEntry, LogResponse, Status, ToolClient } from "../types"
import { message, request, useHub } from "../services/hub"
import { Confirm, CopyValue, Heading, Modal, State } from "../components/UI"

type Props = {tools: ToolClient[]; status: Status}

const CATEGORIES = [
  "mcp",
  "tool",
  "auth",
  "security",
  "tunnel",
  "oauth",
  "approval",
  "grant",
  "admin",
  "uac",
  "system",
]

const OUTCOMES = ["ok", "started", "pending", "denied", "rejected", "failed"]

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatTime(ts: string): string {
  if (!ts) return "—"
  const date = new Date(ts)
  if (Number.isNaN(date.getTime())) return ts
  return date.toLocaleString(undefined, {dateStyle: "medium", timeStyle: "medium"})
}

function levelTone(level: string): "good" | "warn" | "bad" | "off" {
  if (level === "error") return "bad"
  if (level === "warning") return "warn"
  return "off"
}

function outcomeTone(outcome: string): "good" | "warn" | "bad" | "off" {
  if (outcome === "ok") return "good"
  if (outcome === "pending" || outcome === "started") return "warn"
  if (outcome === "denied" || outcome === "rejected" || outcome === "failed") return "bad"
  return "off"
}

export function Logs({tools, status}: Props) {
  const {busy, clear} = useHub()
  const [data, setData] = useState<LogResponse>()
  const [issue, setIssue] = useState("")
  const [category, setCategory] = useState("")
  const [level, setLevel] = useState("")
  const [outcome, setOutcome] = useState("")
  const [search, setSearch] = useState("")
  const [limit, setLimit] = useState("300")
  const [autoRefresh, setAutoRefresh] = useState(false)
  const [selected, setSelected] = useState<LogEntry>()
  const [confirmClear, setConfirmClear] = useState(false)
  const [tick, setTick] = useState(0)

  const actorLabel = (actor?: string) => {
    if (!actor) return "—"
    if (actor.startsWith("mcp:")) {
      const id = actor.slice(4)
      const client = tools.find(t => t.id === id)
      return client ? client.label : id
    }
    return actor
  }

  const loadLogs = useCallback(async () => {
    const params = new URLSearchParams()
    params.set("limit", limit)
    if (category) params.set("category", category)
    if (level) params.set("level", level)
    if (outcome) params.set("outcome", outcome)
    if (search.trim()) params.set("search", search.trim())
    return request<LogResponse>("logs?" + params.toString().replace(/\*/g, "%2A"))
  }, [category, level, outcome, search, limit])

  useEffect(() => {
    if (busy) return
    let active = true
    loadLogs().then(resp => {
      if (active) {
        setData(resp)
        setIssue("")
      }
    }).catch(err => {
      if (active) setIssue(message(err))
    })
    return () => {active = false}
  }, [status, busy, tick, loadLogs])

  useEffect(() => {
    if (!autoRefresh) return
    const timer = setInterval(() => {
      if (!document.hidden && !busy) setTick(t => t + 1)
    }, 5000)
    return () => clearInterval(timer)
  }, [autoRefresh, busy])

  return <>
    <Heading
      title="Logs"
      detail="Complete activity log of MCP tool calls, auth attempts, rejections, commands, edits, and bridge events."
    >
      <div className="actions">
        <button disabled={busy} onClick={() => setTick(t => t + 1)}><RefreshCw/>Refresh logs</button>
        <button className="red" disabled={busy || !data?.total_lines} onClick={() => {clear(); setConfirmClear(true)}}>
          <Trash2/>Clear logs
        </button>
      </div>
    </Heading>

    <section>
      <article>
        <div className="split">
          <div>
            <strong>Log file</strong>
            <p>{!data ? (issue ? "Unavailable" : "Loading…") : <>{data.total_lines.toLocaleString()} total entries · {formatBytes(data.size_bytes)} · {data.max_mb > 0 ? `Rollover at ${data.max_mb} MB` : "No rollover limit"}{data.filtered_total !== data.total_lines ? ` · ${data.filtered_total.toLocaleString()} matching filter` : ""}</>}</p>
          </div>
          <label className="check">
            <input type="checkbox" checked={autoRefresh} onChange={e => setAutoRefresh(e.target.checked)}/>
            Auto-refresh (5s)
          </label>
        </div>
        {data?.path && <CopyValue label="log file path" value={data.path}/>}
      </article>
      <article>
        <div className="log-filters">
          <input
            aria-label="Search logs"
            placeholder="Search event, path, command, IP, error…"
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
          <select aria-label="Filter by category" value={category} onChange={e => setCategory(e.target.value)}>
            <option value="">All categories</option>
            {CATEGORIES.map(c => <option key={c} value={c}>{c}</option>)}
          </select>
          <select aria-label="Filter by level" value={level} onChange={e => setLevel(e.target.value)}>
            <option value="">All levels</option>
            <option value="info">info</option>
            <option value="warning">warning</option>
            <option value="error">error</option>
          </select>
          <select aria-label="Filter by outcome" value={outcome} onChange={e => setOutcome(e.target.value)}>
            <option value="">All outcomes</option>
            {OUTCOMES.map(o => <option key={o} value={o}>{o}</option>)}
          </select>
          <select aria-label="Log entry limit" value={limit} onChange={e => setLimit(e.target.value)}>
            <option value="100">Latest 100</option>
            <option value="300">Latest 300</option>
            <option value="1000">Latest 1000</option>
          </select>
        </div>
      </article>
    </section>

    {data?.write_error && <p className="alert">Log file write error: {data.write_error}</p>}
    {issue && <p className="alert">{issue}</p>}
    {data && <section className="table logs">
      {!data.entries.length ? (
        <article><p>{data.total_lines ? "No log entries match the current filter." : "No log entries yet."}</p></article>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Level</th>
              <th>Event</th>
              <th>Actor</th>
              <th>Outcome</th>
              <th>Summary</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.entries.map((entry, idx) => (
              <tr key={`${entry.ts}-${entry.event}-${idx}`}>
                <td>{formatTime(entry.ts)}</td>
                <td><State tone={levelTone(entry.level)}>{entry.level}</State></td>
                <td><code>{entry.event}</code><p>{entry.category}{entry.surface ? ` · ${entry.surface}` : ""}</p></td>
                <td>{actorLabel(entry.actor)}</td>
                <td><State tone={outcomeTone(entry.outcome)}>{entry.outcome}</State></td>
                <td className="log-msg">{entry.message || "—"}</td>
                <td>
                  <button onClick={() => {clear(); setSelected(entry)}}>View</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>}

    {selected && (
      <Modal title={selected.event} close={() => setSelected(undefined)}>
        <div className="review">
          <span>Timestamp</span><code>{selected.ts}</code>
          <span>Category / Level / Outcome</span>
          <code>{selected.category} · {selected.level} · {selected.outcome}</code>
          {selected.actor && <><span>Actor</span><code>{actorLabel(selected.actor)} ({selected.actor})</code></>}
          {selected.surface && <><span>Surface</span><code>{selected.surface}</code></>}
          {selected.target && <><span>Target</span><code>{selected.target}</code></>}
          {selected.message && <><span>Message</span><pre>{selected.message}</pre></>}
          <span>Full event JSON</span>
          <pre>{JSON.stringify(selected, null, 2)}</pre>
        </div>
        <footer>
          <button onClick={() => setSelected(undefined)}>Close</button>
        </footer>
      </Modal>
    )}

    {confirmClear && (
      <Confirm
        title="Clear log file?"
        label="Clear log file"
        close={() => setConfirmClear(false)}
        action={async () => {
          const cleared = await request<LogResponse>("logs", "DELETE")
          setData(cleared)
        }}
      >
        This empties <code>{data?.path || "bridge.log"}</code> permanently. The clear action itself is still recorded in the SQLite audit log.
      </Confirm>
    )}
  </>
}

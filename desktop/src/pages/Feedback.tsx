import { useEffect, useState } from "react"
import type { FeedbackItem, FeedbackKind, FeedbackStatus, Status, ToolClient } from "../types"
import { message, request, useHub, when } from "../services/hub"
import { Confirm, Heading, Modal, State } from "../components/UI"

type Props = {tools: ToolClient[]; status: Status}

const STATUS_LABELS: Record<FeedbackStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  resolved: "Resolved",
  dismissed: "Dismissed"
}

function statusTone(status: FeedbackStatus): "good" | "warn" | "bad" | "off" {
  if (status === "resolved") return "good"
  if (status === "in_progress") return "warn"
  if (status === "open") return "bad"
  return "off"
}

function levelTone(level: string | null): "good" | "warn" | "bad" | "off" {
  if (level === "critical" || level === "high") return "bad"
  if (level === "medium") return "warn"
  return "off"
}

export function Feedback({tools, status}: Props) {
  const {run, busy, clear} = useHub()
  const [items, setItems] = useState<FeedbackItem[]>()
  const [issue, setIssue] = useState("")
  const [kindFilter, setKindFilter] = useState<"all" | FeedbackKind>("all")
  const [statusFilter, setStatusFilter] = useState<"all" | FeedbackStatus>("all")
  const [selected, setSelected] = useState<FeedbackItem>()
  const [remove, setRemove] = useState<FeedbackItem>()

  const clientLabel = (id: string) => tools.find(t => t.id === id)?.label || id

  useEffect(() => {
    if (busy) return
    let active = true
    const params = new URLSearchParams()
    if (kindFilter !== "all") params.set("kind", kindFilter)
    if (statusFilter !== "all") params.set("status", statusFilter)
    const query = params.toString() ? `?${params.toString()}` : ""
    request<FeedbackItem[]>("feedback" + query).then(rows => {
      if (active) {
        setItems(rows)
        setIssue("")
        setSelected(prev => prev ? rows.find(r => r.id === prev.id) : undefined)
      }
    }).catch(error => {
      if (active) setIssue(message(error))
    })
    return () => {active = false}
  }, [status, busy, kindFilter, statusFilter])

  async function setStatus(item: FeedbackItem, next: FeedbackStatus) {
    await run(
      () => request<FeedbackItem>("feedback/" + item.id, "PATCH", {status: next}),
      `Marked ${STATUS_LABELS[next].toLowerCase()}.`
    )
  }

  return <>
    <Heading title="Feedback" detail="Review feature requests and bug reports submitted via MCP tools."/>
    <div className="split subhead">
      <h2>Submissions{items && ` (${items.length})`}</h2>
      <div className="actions">
        <select aria-label="Filter by type" value={kindFilter} onChange={e => setKindFilter(e.target.value as "all" | FeedbackKind)}>
          <option value="all">All types</option>
          <option value="bug">Bugs</option>
          <option value="feature">Feature requests</option>
        </select>
        <select aria-label="Filter by status" value={statusFilter} onChange={e => setStatusFilter(e.target.value as "all" | FeedbackStatus)}>
          <option value="all">All statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In progress</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
        </select>
      </div>
    </div>
    {issue && <p className="alert">{issue}</p>}
    <section>
      {!items && <article><p>{issue ? "Unavailable" : "Loading…"}</p></article>}
      {items?.length === 0 && <article><p>No feedback items match the current filter.</p></article>}
      {items?.map(item => {
        const level = item.kind === "bug" ? item.severity : item.priority
        const levelLabel = item.kind === "bug" ? `Severity: ${level}` : `Priority: ${level}`
        return <article key={item.id}>
          <div className="split">
            <div>
              <strong>{item.title}</strong>
              <p>
                {item.kind === "bug" ? "Bug report" : "Feature request"}
                {item.category ? ` · ${item.category}` : ""}
                {` · ${clientLabel(item.client_id)} · ${when(item.created_at)}`}
              </p>
            </div>
            <div className="actions">
              {level && <State tone={levelTone(level)}>{levelLabel}</State>}
              <State tone={statusTone(item.status)}>{STATUS_LABELS[item.status]}</State>
              <button onClick={() => {clear(); setSelected(item)}}>View details</button>
            </div>
          </div>
        </article>
      })}
    </section>

    {selected && <Modal title={selected.kind === "bug" ? "Bug report" : "Feature request"} close={() => setSelected(undefined)}>
      <div className="review">
        <strong>{selected.title}</strong>
        <span>{selected.kind === "bug" ? "Severity" : "Priority"}</span>
        <State tone={levelTone(selected.kind === "bug" ? selected.severity : selected.priority)}>
          {selected.kind === "bug" ? selected.severity : selected.priority}
        </State>
        {selected.category && <><span>Category</span><code>{selected.category}</code></>}
        <span>Submitted by</span><code>{clientLabel(selected.client_id)} ({selected.client_id})</code>
        <span>Created</span><code>{when(selected.created_at)}</code>
        <span>Description</span>
        <pre>{selected.description}</pre>
        {selected.details && <><span>Details</span><pre>{selected.details}</pre></>}
        <label>Status
          <select value={selected.status} disabled={busy}
            onChange={e => void setStatus(selected, e.target.value as FeedbackStatus)}>
            <option value="open">Open</option>
            <option value="in_progress">In progress</option>
            <option value="resolved">Resolved</option>
            <option value="dismissed">Dismissed</option>
          </select>
        </label>
      </div>
      <footer className="review-actions">
        <button className="red" disabled={busy} onClick={() => {setRemove(selected); setSelected(undefined)}}>Delete</button>
        {selected.status !== "resolved" &&
          <button className="primary" disabled={busy} onClick={() => void setStatus(selected, "resolved")}>Mark resolved</button>}
      </footer>
    </Modal>}

    {remove && <Confirm title="Delete feedback item?" label="Delete item" close={() => setRemove(undefined)}
      action={() => request("feedback/" + remove.id, "DELETE")}>
      This permanently deletes {remove.title} from local storage.
    </Confirm>}
  </>
}

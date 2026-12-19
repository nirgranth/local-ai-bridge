import { WebConnectors } from "./WebConnectors"
import { ToolAccess } from "../components/Permissions"
import { useEffect, useState } from "react"
import type { ActiveGrants, Approval, Status, ToolClient, Workspace } from "../types"
import { message, request, useHub, when } from "../services/hub"
import { Confirm, Heading, Modal, State } from "../components/UI"

type Props = {workspaces: Workspace[]; tools: ToolClient[]; status: Status; base: string}
type Decision = "deny" | "once" | "session" | "forever"

export function MCP({workspaces, tools, status}: Props) {
  const {run, busy, clear} = useHub()
  const [remove, setRemove] = useState<ToolClient>()
  const [pending, setPending] = useState<Approval[]>()
  const [grants, setGrants] = useState<ActiveGrants>()
  const [issue, setIssue] = useState("")
  const [review, setReview] = useState<Approval>()
  const root = (ticket: Approval) =>
    ticket.workspace_label ||
    workspaces.find(w => w.id === ticket.workspace_id)?.root ||
    ticket.workspace_id
  const client = (id: string) => tools.find(t => t.id === id)?.label || id

  useEffect(() => {
    if (busy) return
    let active = true
    Promise.all([
      request<Approval[]>("mcp/approvals"),
      request<ActiveGrants>("mcp/grants"),
    ]).then(([items, activeGrants]) => {
      if (active) {
        setPending(items)
        setGrants(activeGrants)
        setIssue("")
      }
    }).catch(error => {if (active) setIssue(message(error))})
    return () => {active = false}
  }, [status, busy])

  async function decide(ticket: Approval, decision: Decision) {
    const labelMap: Record<Decision, string> = {
      deny: "Request denied.",
      once: "Approved for one matching retry before expiry.",
      session: "Approved for this chat/session.",
      forever: "Allowed forever for this account."
    }
    if (await run(() => request("mcp/approvals/" + ticket.id, "POST", {decision}), labelMap[decision])) {
      setReview(undefined)
    }
  }
  const resolved = (id: string) => !!pending?.some(t => t.id === id)
  const grantCount = grants && grants.session_grants.length + grants.one_time_approvals.length
  const unknown = issue ? "Unavailable" : "Loading…"
  return <>
    <Heading title="MCP connections" detail="Connect Gemini, Claude, ChatGPT, or any MCP web client, manage file and CLI tiers, and review active grants and pending tool actions."/>
    <WebConnectors web={status.web_mcp} workspaces={workspaces}
      accounts={tools.filter(t => !t.revoked_at && t.web_client_id)}/>
    <h2 className="subhead">Pending approvals{pending && ` (${pending.length})`}</h2>
    {issue && <p className="alert">{issue}</p>}
    <section>
      {!pending && <article><p>{unknown}</p></article>}
      {pending?.length === 0 && <article><p>No requests awaiting review.</p></article>}
      {pending?.map(t => <article key={t.id}><div className="split">
        <div><strong>{client(t.client_id)}</strong> · <code>{t.tool}</code><p><code>{t.path}</code></p></div>
        <button onClick={() => {clear(); setReview(t)}}>Review request</button>
      </div></article>)}
    </section>
    <h2 className="subhead">Active grants &amp; one-time approvals{grants && ` (${grantCount})`}</h2>
    <section>
      {!grants && <article><p>{unknown}</p></article>}
      {grantCount === 0 && <article><p>No active session grants or unconsumed one-time approvals.</p></article>}
      {grants?.session_grants.map(g => <article key={`${g.client_id}:${g.session_key}:${g.category}`}>
        <div className="split">
          <div>
            <strong>{client(g.client_id)}</strong> · <State tone="warn">Session: {g.category}</State>
            <p>{g.session_scoped ? "Scoped to current MCP chat session" : "Scoped to active sharing session"}</p>
          </div>
          <button disabled={busy} onClick={() => run(
            () => request(`mcp/clients/${g.client_id}/session-grants/${g.category}`, "DELETE"),
            `Revoked ${g.category} session grant.`
          )}>Revoke {g.category}</button>
        </div>
      </article>)}
      {grants?.one_time_approvals.map(t => <article key={t.id}>
        <div className="split">
          <div>
            <strong>{client(t.client_id)}</strong> · <code>{t.tool}</code> · <State tone="good">Approved once</State>
            <p><code>{t.command ?? t.path}</code> · {root(t)} · expires {when(t.expires_at)}</p>
          </div>
          <button className="red" disabled={busy} onClick={() => run(
            () => request(`mcp/approvals/${t.id}`, "DELETE"),
            "One-time approval cancelled."
          )}>Cancel approval</button>
        </div>
      </article>)}
    </section>
    {tools.filter(t => !t.revoked_at && !t.web_client_id).map(t => <article key={t.id}>
      <div className="split"><h3>{t.label}</h3><span>{t.remote ? "External OAuth" : "Remote identity"}</span>
        {!!t.active_session_grants?.length && <State tone="warn">Session: {t.active_session_grants.join(", ")}</State>}
        <div className="actions">
          {!!t.active_session_grants?.length && <button disabled={busy}
            onClick={() => run(() => request("mcp/clients/" + t.id + "/session-grants", "DELETE"), "Session grants cleared.")}>Clear session grants</button>}
          <ToolAccess client={t} workspaces={workspaces}/>
          <button disabled={busy} className="red" onClick={() => {clear(); setRemove(t)}}>Revoke</button>
        </div>
      </div>
    </article>)}
    {remove && <Confirm title="Revoke MCP access?" label="Revoke client" close={() => setRemove(undefined)}
      action={() => request("mcp/clients/" + remove.id, "DELETE")}>This permanently disables access for {remove.label} and cancels pending approvals.</Confirm>}
    {review && <Modal title="Review MCP request" close={() => setReview(undefined)}>
      <div className="review">
        <strong>{client(review.client_id)} · {review.tool}</strong><code>{review.client_id}</code>
        <span>Workspace</span><code>{root(review)}</code>
        <span>Path</span><code>{review.path}</code>
        {review.tool === "run_powershell" && <p className="alert">This runs as you and can access files outside this workspace. Only approve commands you understand.</p>}
        {review.tool === "run_admin_command" && <p className="alert">This runs with Administrator privileges through the persistent UAC helper.</p>}
        {review.tool === "browser_task" && <p className="alert">These steps can submit forms and change data. The client receives the page text.</p>}
        {review.command !== null && <><span>Command</span><pre>{review.command}</pre></>}
        {review.content !== null && <><span>Proposed file contents ({review.content.length.toLocaleString()} characters)</span><pre>{review.content}</pre></>}
        {review.tool === "delete_file" && <strong className="red">This permanently deletes the file.</strong>}
        <p>Approve once requires a retry before {when(review.expires_at)}. Session and Forever also apply to future {review.category || "matching"} requests ({review.session_scoped ? "scoped to this MCP chat session" : "active sharing session"}).</p>
      </div>
      <footer className="review-actions">
        <button disabled={busy || !resolved(review.id)} onClick={() => decide(review,"deny")}>Deny</button>
        <button disabled={busy || !resolved(review.id)} onClick={() => decide(review,"once")}>Approve once</button>
        <button disabled={busy || !resolved(review.id)} onClick={() => decide(review,"session")}>Allow for session</button>
        <button className="danger" disabled={busy || !resolved(review.id)} onClick={() => decide(review,"forever")}>Allow forever</button>
      </footer>
    </Modal>}
  </>
}

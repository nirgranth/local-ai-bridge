import { ChevronRight, FolderOpen, Settings2, ShieldCheck, Unplug, type LucideIcon } from "lucide-react"
import { hasAnyFullPc } from "../components/Permissions"
import { State, Heading, CopyValue } from "../components/UI"
import type { Status, ToolClient, Workspace } from "../types"

type Props = {
  tools: ToolClient[]
  workspaces: Workspace[]
  status: Status
  go: (page: "Workspaces" | "Settings" | "MCP connections") => void
}

function Endpoint({label, count, icon: Icon, open}: {label:string; count:number; icon:LucideIcon; open:()=>void}) {
  return <button className="endpoint" onClick={open}>
    <Icon/><span><strong>{count}</strong>{label}</span>
  </button>
}

function Wire() {
  return <svg className="wire" viewBox="0 0 90 20" preserveAspectRatio="none" aria-hidden="true">
    <path d="M0 10H90"/><path d="M39 5L45 10L39 15"/>
  </svg>
}

function Service({title, state, url}: {title:string; state:string; url:string}) {
  return <div className="server">
    <div className="split"><h3>{title}</h3>
      <State tone={state === "running" ? "good" : "off"}>{state === "running" ? "Running" : state}</State>
    </div>
    {state==="Off" ? <p>{url}</p> : <CopyValue label={title + " URL"} value={url}/>}
  </div>
}

export function Overview({status, tools, workspaces, go}: Props) {
  const activeApps = tools.filter(t => !t.revoked_at && t.web_client_id)
  const fullPcCount = activeApps.filter(t => hasAnyFullPc(t)).length
  return <>
    <Heading title="Overview" detail="Local AI Bridge — MCP workspace sharing for Gemini, Claude, ChatGPT, and other AI clients.">
      <button onClick={() => go("Settings")}><Settings2/>Manage service</button>
    </Heading>
    <section className="connectors"><article className="split">
      <div><h3>AI Web Connectors · MCP</h3>
        <p>{status.web_mcp?.running ? "Sharing is on · " + status.web_mcp.linked.length + " linked" :
          "Use local tools, workspaces, and PowerShell from Gemini, Claude, ChatGPT, or any MCP web client."}</p></div>
      <button className="primary" onClick={() => go("MCP connections")}>
        {status.web_mcp?.running ? "Manage AI connectors" : "Connect AI client"}<ChevronRight/>
      </button>
    </article></section>
    <section className="network" aria-label="MCP connections">
      <div className="lane">
        <Endpoint icon={Unplug} label="AI apps" count={activeApps.length} open={() => go("MCP connections")}/>
        <Wire/><Service title="AI Web MCP" state={status.web_mcp?.running ? "running" : "Off"} url={status.web_mcp?.url || "Sharing paused"}/><Wire/>
        <Endpoint icon={FolderOpen} label="Workspaces" count={workspaces.length} open={() => go("Workspaces")}/>
      </div>
    </section>
    <section>
      <article className="split">
        <div>
          <h3><ShieldCheck/> Access &amp; UAC status</h3>
          <p>
            {status.pending_approvals ? `${status.pending_approvals} pending approval(s)` : "No pending approvals"}
            {" · "}
            {fullPcCount ? `${fullPcCount} account(s) with Full PC tiers` : "Workspace-scoped only"}
            {" · "}
            {status.uac ? `UAC helper: ${status.uac.mode === "task" ? "Installed Task" : "Portable / Session"}${status.uac.helper_running ? " (active)" : ""}` : "UAC idle"}
          </p>
        </div>
        <button onClick={() => go("Settings")}>Configure UAC</button>
      </article>
    </section>
  </>
}

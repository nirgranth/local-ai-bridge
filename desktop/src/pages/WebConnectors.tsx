import { useState } from "react"
import { Plus } from "lucide-react"
import { Permissions, ToolAccess, hasAnyFullPc, initialDraft, loadDefaultGuards, type PermissionDraft } from "../components/Permissions"
import { Confirm, CopyValue, Modal, State, Submit } from "../components/UI"
import { request, useHub } from "../services/hub"
import type { CliRule, Status, ToolClient, Workspace } from "../types"

type Props = {web: Status["web_mcp"]; accounts: ToolClient[]; workspaces: Workspace[]}
type Pair = {client_id: string; client_secret: string}
type Details = Pair & {id:string; label:string; url?:string; pairing_code?:string}
type Editor = {replace?: ToolClient; guards?: CliRule[]}

const clients = "web-mcp/clients"
const loopback = "127.0.0.1"

function summarizeTiers(a: ToolClient): string {
  const parts: string[] = [`Workspaces: ${a.tier_workspaces}`]
  if (a.tier_user_files !== "none") parts.push(`User files: ${a.tier_user_files}`)
  if (a.tier_system !== "none") parts.push(`System: ${a.tier_system}`)
  if (a.tier_ssh_secrets !== "none") parts.push(`Secrets: ${a.tier_ssh_secrets}`)
  if (a.tier_browser_data !== "none") parts.push(`Browser data: ${a.tier_browser_data}`)
  if (a.tier_databases !== "none") parts.push(`Databases: ${a.tier_databases}`)
  if (a.write_mode !== "deny") parts.push(`Writes: ${a.write_mode}`)
  if (a.normal_cli_tier !== "none") parts.push(`CLI: ${a.normal_cli_tier} (${a.command_mode})`)
  if (a.admin_cli_tier !== "none") parts.push(`Admin CLI: ${a.admin_cli_tier} (${a.admin_mode})`)
  if (a.browser_mode !== "deny") parts.push(`Browser: ${a.browser_mode}`)
  return parts.join(" · ")
}

export function WebConnectors({web, accounts, workspaces}: Props) {
  const {run, busy, clear} = useHub()
  const [editor, edit] = useState<Editor>()
  const [stop, setStop] = useState(false)
  const [remove, revoke] = useState<ToolClient>()
  const [details, show] = useState<Details>()
  const [settings, configure] = useState(false)
  const external = web?.provider === "external"
  const start = external ? "Check proxy and start sharing" : "Start sharing via ngrok"

  async function setup(id:string, label:string) {
    const data = await request<Pair>(clients + "/" + id + "/setup", "POST")
    show({...data, id, label})
  }

  return <section className="connectors">
    <article>
      <div className="split">
        <h2>AI Web Connectors · MCP</h2>
        <State tone={web?.running ? "good" : "off"}>{web?.running ? "Sharing on" : "Sharing off"}</State>
        <div className="actions">
          {web?.running ? <button disabled={busy} onClick={() => {clear(); setStop(true)}}>Stop sharing</button> :
            <button disabled={busy || !web} onClick={() => {clear(); configure(true)}}>Tunnel settings</button>}
          <button className="primary" disabled={busy || !web}
            onClick={() => run(async () => edit({guards: await loadDefaultGuards()}))}><Plus/>Add AI account</button>
        </div>
      </div>
      <p>Connect Gemini, Claude, ChatGPT, or any OAuth MCP client. Give each account its own Client ID, Client Secret, file tiers, and CLI rules.</p>
      {!web?.domain && <p>Open <strong>Tunnel settings</strong> to save one HTTPS address for all AI connectors.</p>}
      {web?.domain && !web.running && <>
        <p>Saved address · <code>https://{web.domain}{web.base_path || ""}/mcp</code></p>
        {external && <p>Start your proxy to <code>{`http://${loopback}:${web.port}`}</code> first. Never publish the dashboard port.</p>}
        {!!accounts.length && <button disabled={busy || !web.available} onClick={() => run(
          () => request("web-mcp/start","POST"),"Public MCP check passed. Open Setup details to link an AI client."
        )}>{busy ? "Checking public access…" : start}</button>}
      </>}
      {web?.running && web.url && <CopyValue label="shared MCP URL" value={web.url}/>}
      {web?.domain && !web.available && <p className="alert">Check your token in Tunnel settings.</p>}
    </article>
    {accounts.map(a => <article key={a.id}>
      <div className="split">
        <h3>{a.label}</h3>
        {web?.linked.includes(a.id) && <State tone="good">Linked</State>}
        {!!a.active_session_grants?.length && <State tone="warn">Session: {a.active_session_grants.join(", ")}</State>}
        <div className="actions">
          {!!a.active_session_grants?.length && <button disabled={busy}
            onClick={() => run(() => request("mcp/clients/" + a.id + "/session-grants", "DELETE"), "Session grants cleared.")}>Clear session grants</button>}
          <ToolAccess client={a} workspaces={workspaces}/>
          <button disabled={busy} onClick={() => run(() => setup(a.id,a.label))}>Setup details</button>
          <button disabled={busy} onClick={() => {clear(); edit({replace:a})}}>Rotate credentials</button>
          <button className="red" disabled={busy} onClick={() => {clear(); revoke(a)}}>Revoke</button>
        </div>
      </div>
      <p>Client ID · <code>{a.web_client_id}</code></p>
      <p>{summarizeTiers(a)}</p>
      <p><code>{a.workspace_ids.map(id => workspaces.find(w => w.id === id)?.root || id).join("\n") || (hasAnyFullPc(a) ? "Full PC fixed drives" : "No workspaces assigned")}</code></p>
    </article>)}
    {settings && web && <TunnelSettings web={web} close={() => configure(false)}/>}
    {editor && <Credentials {...editor} workspaces={workspaces} close={() => edit(undefined)}
      saved={async data => {
        edit(undefined)
        if (web?.running) await setup(data.id, data.label)
        else show(data)
      }}/>}
    {details && <Modal title={"Connect " + details.label} close={() => show(undefined)}>
      <div className="web-setup">
        {!web?.running ? <>
          <h3>Use your saved HTTPS address</h3>
          <p>Only MCP and its OAuth endpoints are shared. Your proxy handles OAuth traffic and tool data. Your dashboard stays local.</p>
          {external && web?.domain && <p>Start your proxy to <code>{`${loopback}:${web.port}`}</code> first.</p>}
          <button className="primary" disabled={!web?.available || busy} onClick={() => run(async () => {
            await request("web-mcp/start", "POST")
            await setup(details.id,details.label)
          })}>{busy ? "Checking public access…" : start}</button>
          {!web?.available && <button onClick={() => {show(undefined); configure(true)}}>Tunnel settings</button>}
        </> : details.url === web.url && details.url && details.pairing_code ? <>
          <h3>1. Add a custom MCP connector in your AI client</h3>
          <p>Works with Gemini Connected Apps, Claude Web Integrations, ChatGPT MCP Connectors, or any OAuth MCP client. Paste the Server URL below.</p>
          <strong>Server URL</strong><CopyValue label="Server URL" value={details.url}/>
        </> : <p>Sharing changed. Reopen Setup details for a fresh address and code.</p>}
        <h3>{web?.running && "2. "}OAuth credentials</h3>
        <p>Paste both required values into your AI client (under Advanced / OAuth settings). Keep the secret private.</p>
        <strong>Client ID</strong><CopyValue label="Client ID" value={details.client_id}/>
        <strong>Client Secret</strong><CopyValue secret label="Client Secret" value={details.client_secret}/>
        {web?.running && details.url === web.url && details.pairing_code && <>
          <h3>3. Authorize in the browser</h3>
          <p>Continue to OAuth sign-in and enter this code once on the Local AI Bridge consent page. Reopen Setup details for a new code after 10 minutes.</p>
          <strong>One-time pairing code</strong><CopyValue secret label="pairing code" value={details.pairing_code}/>
        </>}
      </div>
      <footer><button disabled={busy} onClick={() => show(undefined)}>Done</button></footer>
    </Modal>}
    {stop && <Confirm title="Stop sharing?" label="Pause access" close={() => setStop(false)}
      action={() => request("web-mcp/stop","POST")}>The MCP listener will close. Saved settings and unexpired authorizations remain. Revoke an account to remove access permanently. {external && "Stop your external proxy separately."}</Confirm>}
    {remove && <Confirm title="Revoke AI connection?" label="Revoke connection" close={() => revoke(undefined)}
      action={() => request("mcp/clients/" + remove.id,"DELETE")}>Delete the credentials and end access for {remove.label}. Remove the custom connector in your AI client too.</Confirm>}
  </section>
}

function TunnelSettings({web,close}:{web:NonNullable<Status["web_mcp"]>;close:()=>void}) {
  const {run}=useHub()
  const [external,setExternal]=useState(web.provider==="external")
  const [domain,setDomain]=useState(web.domain || "")
  const [basePath,setBasePath]=useState(web.base_path || "")
  const [port,setPort]=useState(String(web.port))
  const [rateLimit,setRateLimit]=useState(String(web.rate_limit ?? 0))
  const [redirects,setRedirects]=useState((web.redirect_uris || []).join("\n"))
  const host=domain.trim().toLowerCase().replace(/^https:\/\//,"").replace(/(\/mcp)?\/?$/,"")
  const safeHost=/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,63}$/.test(host)
  const rawPath=basePath.trim().replace(/\/+$/,"").replace(/\/mcp$/,"").replace(/\/+$/,"")
  const normPath=external && rawPath ? (rawPath.startsWith("/") ? rawPath : "/" + rawPath) : ""
  const safePath=!normPath || (
    !normPath.startsWith("/.well-known") &&
    normPath.slice(1).split("/").every(seg => /^[A-Za-z0-9._-]+$/.test(seg) && seg !== "." && seg !== "..")
  )
  const localUrl=`http://${loopback}:${Number(port)}`
  const funnelCmd=normPath
    ? [
        `tailscale funnel --bg --https=443 --set-path=${normPath} ${localUrl}${normPath}`,
        `tailscale funnel --bg --https=443 --set-path=/.well-known/oauth-protected-resource${normPath} ${localUrl}/.well-known/oauth-protected-resource${normPath}`,
        `tailscale funnel --bg --https=443 --set-path=/.well-known/oauth-authorization-server${normPath} ${localUrl}/.well-known/oauth-authorization-server${normPath}`,
      ].join("\n")
    : "tailscale funnel " + Number(port)
  return <Modal title="Tunnel settings" close={close}>
    <form autoComplete="off" onSubmit={async e=>{
      e.preventDefault()
      const form=new FormData(e.currentTarget)
      const token=String(form.get("token") || "").trim()
      const redirectList=redirects.split(/\r?\n/).map(s=>s.trim()).filter(Boolean)
      if(await run(()=>request("web-mcp/settings","PUT",{
        domain:host,base_path:normPath,provider:external?"external":"ngrok",
        port:external?Number(port):8788,rate_limit:Number(rateLimit) || 0,
        redirect_uris:redirectList,
        ...(token?{authtoken:token}:{}),use_local:form.has("local")
      }),"Address saved. Sharing stays off until you start it.")) close()
    }}>
      <fieldset><legend>Who runs the proxy?</legend>
        <label className="check"><input type="radio" name="mode" checked={external} onChange={()=>setExternal(true)}/>I run my own proxy</label>
        <label className="check"><input type="radio" name="mode" checked={!external} onChange={()=>setExternal(false)}/>Let Local AI Bridge run ngrok when I start sharing</label>
      </fieldset>
      <label>Public HTTPS domain<input data-focus value={domain} onChange={e=>setDomain(e.target.value)} required maxLength={128}
        placeholder={external?"your-device.your-tailnet.ts.net":"your-domain.ngrok-free.app"}/></label>
      {external ? <>
        <label>Subpath (optional)<input value={basePath} onChange={e=>setBasePath(e.target.value)} maxLength={128}
          placeholder="/apps/8788"/></label>
        <label>Dedicated local MCP port<input type="number" required min={1024} max={65535} value={port} onChange={e=>setPort(e.target.value)}/></label>
        <p>Run the proxy command in a terminal first. Local AI Bridge won’t change your proxy. Never forward the management port.</p>
        {host.endsWith(".ts.net") || !safeHost ? <><strong>Tailscale Funnel</strong>
          <CopyValue label="Funnel command" value={funnelCmd}/></> : null}
        {safeHost && host.includes(".ngrok") ? <CopyValue label="ngrok command"
          value={`ngrok http ${localUrl} --inspect=false --url https://${host}`}/> :
          <p>Forward {normPath ? <><code>{normPath}</code> and its scoped <code>/.well-known/*{normPath}</code> routes</> : "the full domain, including OAuth routes,"} to <code>{localUrl}</code>.</p>}
      </> : <>
        <p>Use the Dev Domain assigned to your ngrok account. The embedded agent does not require a separate ngrok program.</p>
        <CopyValue label="ngrok domains link" value="https://dashboard.ngrok.com/domains"/>
        <label>ngrok authtoken<input name="token" type="password" autoComplete="new-password" minLength={16} maxLength={512}
          placeholder={web.token_source==="local"?"Detected local ngrok configuration":web.token_source==="saved"?"Keep saved token":"Paste your ngrok authtoken"}/></label>
        <p>Leave blank to use your saved or local token. A token entered here is encrypted for this Windows user.</p>
        {web.token_source==="saved" && <label className="check"><input type="checkbox" name="local"/>Forget the saved token and use local configuration</label>}
      </>}
      <label>MCP rate limit per minute (0 = unlimited)<input type="number" min={0} max={10000} value={rateLimit} onChange={e=>setRateLimit(e.target.value)}/></label>
      <p>Every request to your public address is written to the activity log, including ones refused by this limit. While the log has no limit, strangers can fill this disk. Set <strong>Activity log rollover</strong> in Settings to prevent that.</p>
      <label>Extra OAuth redirect URIs (optional, one HTTPS URL per line)<textarea rows={2} value={redirects} onChange={e=>setRedirects(e.target.value)}
        placeholder="Gemini, Claude, ChatGPT, Perplexity &amp; VS Code are built in."/></label>
      {web.domain && (host!==web.domain || normPath!==(web.base_path || "")) && <p className="alert">Changing the domain or subpath ends existing web sessions and requires linking each account again.</p>}
      <p>Your proxy provider can process OAuth and tool data. Saving this form keeps public access off.</p>
      <Submit label="Save tunnel settings" disabled={!safeHost || !safePath}/>
    </form>
  </Modal>
}

function Credentials({replace, guards, workspaces, close, saved}: Editor & {
  workspaces: Workspace[]; close: () => void; saved: (data:Details) => Promise<void>
}) {
  const {run} = useHub()
  const [ids, setIds] = useState<string[]>([])
  const [draft, setDraft] = useState<PermissionDraft>(() => initialDraft(replace, guards))
  const [custom, setCustom] = useState(false)
  const validScope = !!replace || ids.length > 0 || hasAnyFullPc(draft)
  return <Modal title={replace ? "Rotate credentials" : "Add AI account"} close={close}>
    <form autoComplete="off" onSubmit={async e => {
      e.preventDefault()
      const form = new FormData(e.currentTarget)
      const label = replace?.label ?? String(form.get("label")).trim()
      const pair = custom ? {client_id:form.get("client_id"), client_secret:form.get("client_secret")} : {}
      await run(async () => {
        const result = replace
          ? await request<Details>(clients + "/" + replace.id + "/rotate", "POST", pair)
          : await request<Details>(clients, "POST", {...pair, label, workspace_ids:ids, ...draft})
        await saved({...result, label})
      })
    }}>
      {replace ? <p>Existing sessions and pending approvals for {replace.label} will end. Update the credentials in your AI client.</p> : <>
        <label>Account label<input name="label" placeholder="Claude / ChatGPT / Gemini" required maxLength={80} data-focus/></label>
        <Permissions workspaces={workspaces} ids={ids} setIds={setIds} draft={draft} setDraft={setDraft}/>
      </>}
      <fieldset><legend>Required OAuth credentials</legend>
        <label className="check"><input type="radio" name="mode" checked={!custom} onChange={() => setCustom(false)}/>Generate Client ID and Client Secret</label>
        <label className="check"><input type="radio" name="mode" checked={custom} onChange={() => setCustom(true)}/>Use my own credentials</label>
        {custom && <>
          <label>Client ID<input required name="client_id" defaultValue={replace?.web_client_id ?? ""}
            pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{2,95}" minLength={3} maxLength={96}/></label>
          <p>Start with a letter or number. Use 3–96 letters, digits, dots, underscores or hyphens.</p>
          <label>Client Secret<input name="client_secret" type="password" required autoComplete="new-password"
            minLength={32} maxLength={256} pattern="[!-~]{32,256}"/></label>
          <p>Use a unique random secret with 32–256 printable ASCII characters and no spaces.</p>
        </>}
      </fieldset>
      <Submit label={replace ? "Replace credentials" : "Create connection"} danger={!!replace} disabled={!validScope}/>
    </form>
  </Modal>
}

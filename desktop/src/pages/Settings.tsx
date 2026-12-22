import { useEffect, useState } from "react"
import { DatabaseBackup, Play, RotateCw, ShieldAlert, Square } from "lucide-react"
import type { Host, LogSettings, Status } from "../types"
import { message, request, service, useHub, when } from "../services/hub"
import { Confirm, CopyValue, Heading, State } from "../components/UI"

type Event = {occurred_at:string; actor:string; operation:string; outcome:string; target_id:string | null}

export function Settings({host, status, offline}: {host: Host; status?: Status; offline: string}) {
  const {busy, run, clear} = useHub()
  const [backup,setBackup] = useState("")
  const [action,setAction] = useState<"stop"|"restart">()
  const [logs,setLogs] = useState<Event[]>()
  const [logSettings,setLogSettings] = useState<LogSettings>()
  const [error,setError] = useState("")
  useEffect(() => {
    if (!status) return
    let active = true
    Promise.all([
      request<Event[]>("audit"),
      request<LogSettings>("logs/settings"),
    ]).then(([items, cfg]) => {
      if (active) {setLogs(items); setLogSettings(cfg); setError("")}
    }).catch(err => {if (active) setError(message(err))})
    return () => {active = false}
  }, [status])

  const uac = status?.uac

  return <>
    <Heading title="Settings" detail="Manage startup, persistent UAC mode, backups, and diagnostics."/>
    {offline && <p className="alert">{offline}</p>}
    <section>
      <article className="split"><h3>Local service</h3>
        <State tone={host.running ? "good" : "off"}>{host.running ? "Running" : "Stopped"}</State>
        <div className="actions">{host.running ? <>
          <button disabled={busy} onClick={() => {clear(); setAction("restart")}}><RotateCw/>Restart</button>
          <button disabled={busy} onClick={() => {clear(); setAction("stop")}}><Square/>Stop</button>
        </> : <button className="primary" disabled={busy} onClick={() => run(() => service("start"))}><Play/>Start service</button>}</div>
      </article>
      <article>
        <form key={host.port + "-" + host.autoStart} onSubmit={e => {
          e.preventDefault()
          const form = new FormData(e.currentTarget)
          void run(() => service("configure", {port:Number(form.get("port")), autoStart:form.has("auto")}), "Preferences saved.")
        }}>
          <label className="check"><input type="checkbox" name="auto" defaultChecked={host.autoStart}/>Start the local service when Local AI Bridge opens</label>
          <label className="port">Local port<input name="port" type="number" min={1} max={65535} defaultValue={host.port} required/></label>
          <div className="split">
            <p>Changing the port restarts a running service. Keep the dashboard port private.</p>
            <button className="primary" disabled={busy}>Save settings</button>
          </div>
        </form>
      </article>
    </section>

    {uac && <>
      <h2 className="subhead">Persistent UAC admin helper</h2>
      <section>
        <article className="split">
          <div>
            <h3><ShieldAlert/> Elevation helper</h3>
            <p>Mode: <strong>{uac.mode === "task" ? "Installed Service/Task (0 UAC prompts)" : "Portable / Session (1 UAC prompt per launch)"}</strong></p>
          </div>
          <State tone={uac.helper_running ? "good" : "off"}>{uac.helper_running ? "Helper active" : "Helper stopped"}</State>
          <div className="actions">
            {uac.helper_running
              ? <button disabled={busy} onClick={() => run(() => request("system/uac/stop", "POST"), "Admin helper stopped.")}>Stop helper</button>
              : <button disabled={busy} onClick={() => run(() => request("system/uac/start", "POST"), "Admin helper started.")}>Start helper</button>}
          </div>
        </article>
        <article>
          <fieldset><legend>UAC interruption mode</legend>
            <label className="check">
              <input type="radio" name="uac_mode" checked={uac.mode === "portable"}
                onChange={() => run(() => request("system/uac", "PUT", {mode: "portable"}), "Switched to Portable / Session UAC mode.")}/>
              Portable / Session mode — prompts once per app launch and across reboots (works everywhere)
            </label>
            <label className="check">
              <input type="radio" name="uac_mode" checked={uac.mode === "task"} disabled={!uac.task_eligible || !uac.task_registered}
                onChange={() => run(() => request("system/uac", "PUT", {mode: "task"}), "Switched to Installed Scheduled Task mode.")}/>
              Installed Service/Task mode — 0 UAC prompts across reboots (Program Files install only; trusts the installed service under your Windows account)
            </label>
          </fieldset>
          <div className="split">
            <p>{uac.task_eligible
              ? (uac.task_registered ? "Scheduled Task is registered for this Program Files binary." : "Register the Scheduled Task once to enable 0-prompt UAC across reboots.")
              : (uac.reason || "Portable/user-folder builds must use Portable / Session mode.")}</p>
            <div className="actions">
              {uac.task_eligible && !uac.task_registered && <button disabled={busy} onClick={() => run(() => request("system/uac/task", "POST"), "Scheduled Task registered.")}>Register UAC task</button>}
              {uac.task_registered && <button className="red" disabled={busy} onClick={() => run(() => request("system/uac/task", "DELETE"), "Scheduled Task removed.")}>Remove UAC task</button>}
            </div>
          </div>
        </article>
      </section>
    </>}

    <h2 className="subhead">Security and backups</h2>
    <section>
      <article>
        <h3>Access controls</h3>
        <p>The local management service listens on 127.0.0.1. Manage AI web connector credentials, file tiers, CLI rules, and approvals in MCP connections.</p>
      </article>
      <article>
        <div className="split"><h3>Database backup</h3>
          <button disabled={busy || !status} onClick={() => run(async () => {
            const result = await request<{path:string}>("backup", "POST")
            setBackup(result.path)
          }, "Backup verified.")}><DatabaseBackup/>Create backup</button>
        </div>
        <p>The backup includes permissions and protected credentials. Keep it private on this PC.</p>
        {backup && <CopyValue label="backup path" value={backup}/>}
      </article>
      {logSettings && <article>
        <form key={logSettings.max_mb} onSubmit={e => {
          e.preventDefault()
          const form = new FormData(e.currentTarget)
          const maxMb = Number(form.get("max_mb"))
          void run(async () => {
            const updated = await request<LogSettings>("logs/settings", "PUT", {max_mb: maxMb})
            setLogSettings(updated)
          }, maxMb === 0 ? "Activity log rollover disabled (no limit)." : `Activity log rollover set to ${maxMb} MB.`)
        }}>
          <h3>Activity log rollover</h3>
          <label className="port">Log rollover limit (MB, 0 = no limit)
            <input name="max_mb" type="number" min={0} max={10240} step={1} defaultValue={logSettings.max_mb} required/>
          </label>
          <div className="split">
            <p>Current limit: <strong>{logSettings.max_mb === 0 ? "No limit" : `${logSettings.max_mb} MB`}</strong> · Saving a smaller limit trims older lines from <code>bridge.log</code> immediately.</p>
            <button className="primary" disabled={busy}>Save log limit</button>
          </div>
          {logSettings.max_mb === 0 && <p>With no limit the log keeps growing. While sharing publicly strangers can fill this disk with rejected requests. Set a limit here to prevent that.</p>}
          {logSettings.write_error && <p className="alert">Log file write error: {logSettings.write_error}</p>}
        </form>
      </article>}
    </section>
    {status && <>
      <div className="split subhead"><h2>Diagnostics</h2><code>LAB v{status.version} · SQLite {status.database}</code></div>
      <p>The SQLite audit log records metadata for the latest 200 events. Full MCP calls, auth rejections, and command details are logged in Logs (<code>bridge.log</code>) with secret redaction.</p>
      {error && <p className="alert">{error}</p>}
      <section className="table audit">
        {!logs?.length ? <article>{logs ? "No events yet." : "Loading audit events…"}</article> :
          <table><thead><tr><th>Time</th><th>Actor</th><th>Operation</th><th>Target</th><th>Outcome</th></tr></thead>
            <tbody>{logs.map((r,i) => <tr key={i}><td>{when(r.occurred_at)}</td><td>{r.actor}</td>
              <td><code>{r.operation}</code></td><td>{r.target_id || "—"}</td><td>{r.outcome}</td></tr>)}</tbody>
          </table>}
      </section>
    </>}
    {action && <Confirm title={action === "stop" ? "Stop service?" : "Restart service?"} label={action === "stop" ? "Stop service" : "Restart service"}
      close={() => setAction(undefined)} action={() => service(action)}>
      Active requests may be interrupted. Pending MCP approvals will expire.
    </Confirm>}
  </>
}

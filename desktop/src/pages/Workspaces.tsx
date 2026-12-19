import { useState } from "react"
import { invoke } from "@tauri-apps/api/core"
import { FolderOpen, FolderPlus, Pencil, Trash2 } from "lucide-react"
import type { Workspace } from "../types"
import { request, useHub } from "../services/hub"
import { Confirm, Empty, Heading, Modal, State, Submit } from "../components/UI"

export function Workspaces({workspaces}: {workspaces: Workspace[]}) {
  const {run, clear} = useHub()
  const [edit, setEdit] = useState<Workspace | "new">()
  const [remove, setRemove] = useState<Workspace>()
  const existing = edit === "new" ? undefined : edit
  const [root, setRoot] = useState("")
  return <>
    <Heading title="Workspaces" detail="Grant AI web connectors and external OAuth MCP clients access to specific project folders.">
      <button className="primary" onClick={() => {clear(); setRoot(""); setEdit("new")}}><FolderPlus/>Add folder</button>
    </Heading>
    <section>
      {!workspaces.length && <Empty title="No folders shared">Add a local project, then assign it to an AI account or OAuth client. New folders are read-only by default.</Empty>}
      {workspaces.map(w => <article key={w.id}>
        <div className="split">
          <div className="row"><FolderOpen/><code>{w.root}</code></div>
          {w.read_only ? <State tone="good">Read only</State> : <State tone="warn">Changes by approval</State>}
          <div className="actions">
            <button onClick={() => {clear(); setEdit(w)}}><Pencil/>Edit permissions</button>
            <button className="plain red" title="Remove folder" aria-label={"Remove " + w.root}
              onClick={() => {clear(); setRemove(w)}}><Trash2/></button>
          </div>
        </div>
        <p>Default exclusions{w.exclusions.length ? " plus " + w.exclusions.join(", ") : ""}</p>
      </article>)}
    </section>
    <p>File tools block sensitive paths, including .env files and private keys. Approved PowerShell commands run with your Windows permissions. Keep projects in separate folders without overlapping roots.</p>
    {edit && <Modal title={existing ? "Edit permissions" : "Add folder"} close={() => setEdit(undefined)}>
      <form onSubmit={async e => {
        e.preventDefault()
        const form = new FormData(e.currentTarget)
        const policy = {
          exclusions: String(form.get("names")).split(/\r?\n/).map(s => s.trim()).filter(Boolean),
          read_only: !form.has("writable")
        }
        if (await run(() => existing
          ? request("workspaces/" + existing.id, "PATCH", policy)
          : request("workspaces", "POST", {root, ...policy}), "Workspace saved.")) setEdit(undefined)
      }}>
        {existing ? <code>{existing.root}</code> : <label>Local project folder
          <span className="row"><input data-focus required placeholder="D:\Projects\Demo" value={root} onChange={e => setRoot(e.target.value)}/>
          <button type="button" onClick={() => run(async () => {
            const path = await invoke<string | null>("pick_folder")
            if (path) setRoot(path)
          })}>Browse</button></span>
        </label>}
        <label className="check"><input type="checkbox" name="writable" defaultChecked={existing ? !existing.read_only : false}/>Allow requests for changes and commands</label>
        <p>Only clients with matching permissions can request changes. Every write, deletion or command obeys each client's approval mode (deny, ask, or allow forever).</p>
        <label>Additional exclusions<textarea rows={4} name="names" defaultValue={existing?.exclusions.join("\n")} placeholder="One file or folder name per line"/></label>
        <p>Enter up to 64 exact names. Paths and wildcards are unsupported.</p>
        <Submit label={existing ? "Save permissions" : "Add workspace"}/>
      </form>
    </Modal>}
    {remove && <Confirm title="Remove workspace?" label="Remove workspace" close={() => setRemove(undefined)}
      action={() => request("workspaces/" + remove.id, "DELETE")}>All clients will lose access to <code>{remove.root}</code>. Files on disk stay in place.</Confirm>}
  </>
}

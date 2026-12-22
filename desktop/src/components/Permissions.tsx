import { useRef, useState } from "react"
import { Plus, Trash2 } from "lucide-react"
import { message, request, useHub } from "../services/hub"
import { Modal, Submit } from "./UI"
import type { CliRule, CliTier, GrantMode, TierLevel, ToolClient, Workspace } from "../types"

const MAX_RULES = 100

export interface PermissionDraft {
  write_mode: GrantMode
  command_mode: GrantMode
  admin_mode: GrantMode
  browser_mode: GrantMode
  tier_workspaces: TierLevel
  tier_user_files: TierLevel
  tier_system: TierLevel
  tier_ssh_secrets: TierLevel
  tier_browser_data: TierLevel
  tier_databases: TierLevel
  normal_cli_tier: CliTier
  admin_cli_tier: CliTier
  cli_rules: CliRule[]
}

export function loadDefaultGuards(): Promise<CliRule[]> {
  return request<CliRule[]>("mcp/cli-rules/defaults")
}

function sameRule(a: CliRule, b: CliRule): boolean {
  return a.effect === b.effect && a.target === b.target && a.match_type === b.match_type && a.pattern === b.pattern
}

export function initialDraft(client?: ToolClient, guards: CliRule[] = []): PermissionDraft {
  return {
    write_mode: client?.write_mode ?? "deny",
    command_mode: client?.command_mode ?? "deny",
    admin_mode: client?.admin_mode ?? "deny",
    browser_mode: client?.browser_mode ?? "deny",
    tier_workspaces: client?.tier_workspaces ?? "read",
    tier_user_files: client?.tier_user_files ?? "none",
    tier_system: client?.tier_system ?? "none",
    tier_ssh_secrets: client?.tier_ssh_secrets ?? "none",
    tier_browser_data: client?.tier_browser_data ?? "none",
    tier_databases: client?.tier_databases ?? "none",
    normal_cli_tier: client?.normal_cli_tier ?? "none",
    admin_cli_tier: client?.admin_cli_tier ?? "none",
    cli_rules: client
      ? client.cli_rules.map(({effect, target, match_type, pattern}) => ({effect, target, match_type, pattern}))
      : guards
  }
}

export function hasAnyFullPc(d: PermissionDraft): boolean {
  return d.tier_user_files !== "none" || d.tier_system !== "none" || d.tier_ssh_secrets !== "none" || d.tier_browser_data !== "none" || d.tier_databases !== "none"
}

function TierSelect({label, value, onChange}: {label:string; value:TierLevel; onChange:(v:TierLevel)=>void}) {
  return <label>{label}
    <select value={value} onChange={e => onChange(e.target.value as TierLevel)}>
      <option value="none">None</option>
      <option value="read">Read only</option>
      <option value="read_write">Read & write</option>
    </select>
  </label>
}

function ModeSelect({label, value, onChange}: {label:string; value:GrantMode; onChange:(v:GrantMode)=>void}) {
  return <label>{label}
    <select value={value} onChange={e => onChange(e.target.value as GrantMode)}>
      <option value="deny">Deny</option>
      <option value="ask">Ask (once / session / forever)</option>
      <option value="allow_forever">Allow forever</option>
    </select>
  </label>
}

function CliTierSelect({label, value, onChange}: {label:string; value:CliTier; onChange:(v:CliTier)=>void}) {
  return <label>{label}
    <select value={value} onChange={e => onChange(e.target.value as CliTier)}>
      <option value="none">None</option>
      <option value="read_only">Read-only inspection</option>
      <option value="scoped">Scoped (custom rules)</option>
      <option value="full">Full arbitrary PowerShell</option>
    </select>
  </label>
}

export function Permissions({workspaces, ids, setIds, draft, setDraft}: {
  workspaces: Workspace[]
  ids: string[]
  setIds: (ids:string[]) => void
  draft: PermissionDraft
  setDraft: (next:PermissionDraft) => void
}) {
  const set = <K extends keyof PermissionDraft>(key: K, value: PermissionDraft[K]) => {
    const next = {...draft, [key]: value}
    if (key === "normal_cli_tier" && value !== "none" && next.command_mode === "deny") next.command_mode = "ask"
    if (key === "normal_cli_tier" && value === "none") next.command_mode = "deny"
    if (key === "command_mode" && value === "deny") next.normal_cli_tier = "none"
    if (key === "admin_cli_tier" && value !== "none" && next.admin_mode === "deny") next.admin_mode = "ask"
    if (key === "admin_cli_tier" && value === "none") next.admin_mode = "deny"
    if (key === "admin_mode" && value === "deny") next.admin_cli_tier = "none"
    setDraft(next)
  }

  const [guardIssue, setGuardIssue] = useState("")
  const latest = useRef(draft)
  latest.current = draft
  async function addDefaultGuards() {
    try {
      const guards = await loadDefaultGuards()
      // The rules may have been edited while the guards were loading.
      const rules = latest.current.cli_rules
      const missing = guards.filter(g => !rules.some(r => sameRule(r, g)))
      const excess = rules.length + missing.length - MAX_RULES
      if (missing.length && excess > 0) {
        setGuardIssue(`Nothing was added. Remove ${excess} ${excess === 1 ? "rule" : "rules"} first: ${missing.length} default guards are missing and an account can have ${MAX_RULES} rules.`)
        return
      }
      setDraft({...latest.current, cli_rules: [...missing, ...rules]})
      setGuardIssue("")
    } catch (error) {
      setGuardIssue(message(error))
    }
  }

  return <>
    <fieldset><legend>Registered workspaces</legend>
      <div className="checklist">
        {workspaces.map(w => <label key={w.id} className="check">
          <input type="checkbox" checked={ids.includes(w.id)} onChange={e => setIds(e.target.checked ? [...ids,w.id] : ids.filter(id => id !== w.id))}/>
          <code>{w.root}{w.read_only ? " (read only)" : ""}</code>
        </label>)}
        {!workspaces.length && <p>No workspace folders added. Enable User files below for Full PC access.</p>}
      </div>
      <div className="tier-grid">
        <TierSelect label="Workspaces access level" value={draft.tier_workspaces} onChange={v => set("tier_workspaces", v)}/>
      </div>
    </fieldset>

    <fieldset><legend>Full PC & sensitive file tiers (safe defaults off)</legend>
      <div className="tier-grid">
        <TierSelect label="User files (fixed drives)" value={draft.tier_user_files} onChange={v => set("tier_user_files", v)}/>
        <TierSelect label="System dirs (Windows, Program Files)" value={draft.tier_system} onChange={v => set("tier_system", v)}/>
        <TierSelect label="SSH & secrets (.ssh, .env, keys)" value={draft.tier_ssh_secrets} onChange={v => set("tier_ssh_secrets", v)}/>
        <TierSelect label="Browser profiles & credentials" value={draft.tier_browser_data} onChange={v => set("tier_browser_data", v)}/>
        <TierSelect label="Databases (*.sqlite, *.db)" value={draft.tier_databases} onChange={v => set("tier_databases", v)}/>
      </div>
      <p>Local AI Bridge control files (admin.dpapi, bridge.sqlite3, and bridge.log) stay protected. Read & write tiers still respect the Write approval mode below.</p>
    </fieldset>

    <fieldset><legend>Tool & CLI approval modes</legend>
      <div className="tier-grid">
        <ModeSelect label="File writes, edits & deletes" value={draft.write_mode} onChange={v => set("write_mode", v)}/>
        <ModeSelect label="Playwright isolated browser" value={draft.browser_mode} onChange={v => set("browser_mode", v)}/>
        <CliTierSelect label="Normal PowerShell CLI tier" value={draft.normal_cli_tier} onChange={v => set("normal_cli_tier", v)}/>
        {draft.normal_cli_tier !== "none" && <ModeSelect label="Normal CLI approval" value={draft.command_mode} onChange={v => set("command_mode", v)}/>}
        <CliTierSelect label="Elevated Admin UAC CLI tier" value={draft.admin_cli_tier} onChange={v => set("admin_cli_tier", v)}/>
        {draft.admin_cli_tier !== "none" && <ModeSelect label="Admin CLI approval" value={draft.admin_mode} onChange={v => set("admin_mode", v)}/>}
      </div>
      <p>Read-only inspection runs a fixed list of commands that neither change files nor start other programs. Git is limited to history commands such as <code>git log</code> and <code>git show</code>. <code>git status</code> is left out because a repository's own settings can make it run programs. Note that PowerShell inspection cmdlets (such as <code>Get-Content</code> and <code>dir</code>) run with your Windows permissions and can read files outside workspaces unless the CLI tier is <code>None</code> or <code>Scoped</code>.</p>
    </fieldset>

    <details open={draft.normal_cli_tier === "scoped" || draft.admin_cli_tier === "scoped"}>
      <summary>Scoped CLI rules ({draft.cli_rules.length})</summary>
      <fieldset><legend>Command allow/deny rules (deny takes precedence)</legend>
        <p><strong>Exact</strong> allows only the text you enter. <strong>Starts with</strong>, <strong>Ends with</strong> and <strong>Regex</strong> allow one statement, so text with a line break or any of <code>{"; | & ` $ < > ( ) { }"}</code> needs an Exact rule. They do not limit the rest of the statement: a rule starting with <code>git</code> allows every git command and option.</p>
        <p>Deny rules check the whole text. The default deny rules guard against common accidents and are not a security boundary, because PowerShell can spell the same action in other ways.</p>
        <div className="routes">
          {draft.cli_rules.map((rule, i) => <div className="rule-row" key={i}>
            <select aria-label={"Rule effect " + (i+1)} value={rule.effect} onChange={e => set("cli_rules", draft.cli_rules.map((r,j) => j===i ? {...r, effect: e.target.value as CliRule["effect"]} : r))}>
              <option value="allow">Allow</option>
              <option value="deny">Deny</option>
            </select>
            <select aria-label={"Rule target " + (i+1)} value={rule.target} onChange={e => set("cli_rules", draft.cli_rules.map((r,j) => j===i ? {...r, target: e.target.value as CliRule["target"]} : r))}>
              <option value="normal">Normal</option>
              <option value="admin">Admin</option>
              <option value="both">Both</option>
            </select>
            <select aria-label={"Rule match " + (i+1)} value={rule.match_type} onChange={e => set("cli_rules", draft.cli_rules.map((r,j) => j===i ? {...r, match_type: e.target.value as CliRule["match_type"]} : r))}>
              <option value="exact">Exact</option>
              <option value="starts_with">Starts with</option>
              <option value="ends_with">Ends with</option>
              <option value="regex">Regex</option>
            </select>
            <input aria-label={"Rule pattern " + (i+1)} required maxLength={512} value={rule.pattern} placeholder="git status"
              onChange={e => set("cli_rules", draft.cli_rules.map((r,j) => j===i ? {...r, pattern: e.target.value} : r))}/>
            <button type="button" className="plain red" aria-label={"Remove rule " + (i+1)}
              onClick={() => set("cli_rules", draft.cli_rules.filter((_,j) => j!==i))}><Trash2/></button>
          </div>)}
          <button type="button" disabled={draft.cli_rules.length >= MAX_RULES}
            title={draft.cli_rules.length >= MAX_RULES ? "Maximum of 100 CLI rules reached." : undefined}
            onClick={() => set("cli_rules", [...draft.cli_rules, {effect:"allow", target:"normal", match_type:"starts_with", pattern:""}])}>
            <Plus/>Add CLI rule
          </button>
          <button type="button" onClick={() => void addDefaultGuards()}>Add missing default guards</button>
          {guardIssue && <p className="alert">{guardIssue}</p>}
          {draft.cli_rules.length >= MAX_RULES && <p>Maximum of 100 CLI rules reached.</p>}
        </div>
      </fieldset>
    </details>
  </>
}

export function ToolAccess({client, workspaces}: {client:ToolClient; workspaces:Workspace[]}) {
  const {busy,run,clear} = useHub()
  const [ids, setIds] = useState<string[]>()
  const [draft, setDraft] = useState<PermissionDraft>()
  return <>
    <button disabled={busy} onClick={() => {clear(); setIds(client.workspace_ids); setDraft(initialDraft(client))}}>Tool access</button>
    {ids && draft && <Modal title={"Tool access · " + client.label} close={() => {setIds(undefined); setDraft(undefined)}}>
      <form onSubmit={async e => {
        e.preventDefault()
        if (await run(() => request("mcp/clients/"+client.id+"/permissions","PUT",{workspace_ids:ids, ...draft}),"Tool access saved.")) {
          setIds(undefined)
          setDraft(undefined)
        }
      }}>
        <p>Saving updates permissions immediately and clears pending approvals and active session grants for this account.</p>
        <Permissions workspaces={workspaces} ids={ids} setIds={setIds} draft={draft} setDraft={setDraft}/>
        <Submit label="Save tool access"/>
      </form>
    </Modal>}
  </>
}

export type TierLevel = "none" | "read" | "read_write"
export type GrantMode = "deny" | "ask" | "allow_forever"
export type CliTier = "none" | "read_only" | "scoped" | "full"

export interface CliRule {
  id?: string
  effect: "allow" | "deny"
  target: "normal" | "admin" | "both"
  match_type: "exact" | "starts_with" | "ends_with" | "regex"
  pattern: string
}

export interface Host {
  running: boolean
  port: number
  autoStart: boolean
  error: string | null
}

export interface UACStatus {
  mode: "portable" | "task"
  helper_running: boolean
  task_registered: boolean
  task_eligible: boolean
  executable_path: string
  reason: string | null
}

export interface Status {
  pending_approvals?: number
  remote_mcp?: boolean
  web_mcp?: {
    available: boolean
    running: boolean
    url: string | null
    linked: string[]
    domain: string | null
    base_path?: string
    rate_limit?: number
    redirect_uris?: string[]
    port: number
    provider: "ngrok" | "external"
    token_source: "local" | "saved" | null
  }
  uac?: UACStatus
  version: string
  services: {management: string; mcp: string}
  database: string
}

export interface Workspace {
  id: string
  root: string
  read_only: boolean
  exclusions: string[]
}

export interface ToolClient {
  id: string
  label: string
  revoked_at: string | null
  remote?: boolean
  web_client_id?: string | null
  workspace_ids: string[]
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
  active_session_grants: string[]
}

export interface Approval {
  id: string
  client_id: string
  workspace_id: string
  tool: string
  path: string
  content: string | null
  command: string | null
  category?: string
  workspace_label?: string
  session_key?: string
  session_scoped?: boolean
  expires_at: string
  status?: string
}

export interface SessionGrant {
  client_id: string
  session_key: string
  category: "write" | "command" | "admin" | "browser"
  session_scoped: boolean
}

export interface ActiveGrants {
  session_grants: SessionGrant[]
  one_time_approvals: Approval[]
}

export type FeedbackKind = "feature" | "bug"
export type FeedbackStatus = "open" | "in_progress" | "resolved" | "dismissed"
export type BugSeverity = "low" | "medium" | "high" | "critical"
export type FeaturePriority = "low" | "medium" | "high"

export interface LogEntry {
  ts: string
  level: string
  category: string
  event: string
  outcome: string
  actor?: string
  surface?: string
  target?: string
  message?: string
  details?: Record<string, unknown>
}

export interface LogSettings {
  path: string
  size_bytes: number
  max_bytes: number
  max_mb: number
  write_error?: string | null
}

export interface LogResponse extends LogSettings {
  total_lines: number
  filtered_total: number
  entries: LogEntry[]
}

export interface FeedbackItem {
  id: string
  kind: FeedbackKind
  created_at: string
  client_id: string
  title: string
  description: string
  details: string | null
  severity: BugSeverity | null
  priority: FeaturePriority | null
  category: string | null
  status: FeedbackStatus
}

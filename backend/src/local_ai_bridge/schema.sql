CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT NOT NULL,
    operation TEXT NOT NULL,
    target_id TEXT,
    outcome TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_clients (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    subject TEXT NOT NULL UNIQUE,
    revoked_at TEXT,
    write_mode TEXT NOT NULL DEFAULT 'deny' CHECK(write_mode IN ('deny', 'ask', 'allow_forever')),
    command_mode TEXT NOT NULL DEFAULT 'deny' CHECK(command_mode IN ('deny', 'ask', 'allow_forever')),
    admin_mode TEXT NOT NULL DEFAULT 'deny' CHECK(admin_mode IN ('deny', 'ask', 'allow_forever')),
    browser_mode TEXT NOT NULL DEFAULT 'deny' CHECK(browser_mode IN ('deny', 'ask', 'allow_forever')),
    tier_workspaces TEXT NOT NULL DEFAULT 'read' CHECK(tier_workspaces IN ('none', 'read', 'read_write')),
    tier_user_files TEXT NOT NULL DEFAULT 'none' CHECK(tier_user_files IN ('none', 'read', 'read_write')),
    tier_system TEXT NOT NULL DEFAULT 'none' CHECK(tier_system IN ('none', 'read', 'read_write')),
    tier_ssh_secrets TEXT NOT NULL DEFAULT 'none' CHECK(tier_ssh_secrets IN ('none', 'read', 'read_write')),
    tier_browser_data TEXT NOT NULL DEFAULT 'none' CHECK(tier_browser_data IN ('none', 'read', 'read_write')),
    tier_databases TEXT NOT NULL DEFAULT 'none' CHECK(tier_databases IN ('none', 'read', 'read_write')),
    normal_cli_tier TEXT NOT NULL DEFAULT 'none' CHECK(normal_cli_tier IN ('none', 'read_only', 'scoped', 'full')),
    admin_cli_tier TEXT NOT NULL DEFAULT 'none' CHECK(admin_cli_tier IN ('none', 'read_only', 'scoped', 'full'))
);

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    root TEXT NOT NULL UNIQUE,
    root_identity TEXT,
    read_only INTEGER NOT NULL DEFAULT 1 CHECK(read_only IN (0, 1)),
    exclusions TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS mcp_grants (
    client_id TEXT NOT NULL REFERENCES mcp_clients(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    PRIMARY KEY(client_id, workspace_id)
);

-- Dedicated OAuth clients for web MCP AI clients.
CREATE TABLE IF NOT EXISTS web_clients (
    mcp_id TEXT PRIMARY KEY REFERENCES mcp_clients(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL UNIQUE,
    secret BLOB NOT NULL,
    fingerprint BLOB NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS web_endpoint (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    domain TEXT NOT NULL,
    protected_token BLOB,
    provider TEXT NOT NULL CHECK(provider IN ('ngrok','external')),
    port INTEGER NOT NULL,
    base_path TEXT NOT NULL DEFAULT '',
    rate_limit INTEGER NOT NULL DEFAULT 0,
    redirect_uris TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS web_sessions (
    mcp_id TEXT PRIMARY KEY REFERENCES web_clients(mcp_id) ON DELETE CASCADE,
    resource TEXT NOT NULL,
    access_digest BLOB NOT NULL UNIQUE,
    refresh_digest BLOB NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    expires INTEGER NOT NULL,
    refresh_until INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cli_rules (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES mcp_clients(id) ON DELETE CASCADE,
    priority INTEGER NOT NULL DEFAULT 0,
    effect TEXT NOT NULL CHECK(effect IN ('allow', 'deny')),
    target TEXT NOT NULL CHECK(target IN ('normal', 'admin', 'both')),
    match_type TEXT NOT NULL CHECK(match_type IN ('exact', 'starts_with', 'ends_with', 'regex')),
    pattern TEXT NOT NULL CHECK(length(pattern) BETWEEN 1 AND 512)
);

CREATE INDEX IF NOT EXISTS cli_rules_client ON cli_rules(client_id, priority);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

INSERT OR IGNORE INTO app_settings(key, value) VALUES ('uac_mode', 'portable');
INSERT OR IGNORE INTO app_settings(key, value) VALUES ('log_max_mb', '0');

CREATE TABLE IF NOT EXISTS feedback (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('feature', 'bug')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    client_id TEXT NOT NULL REFERENCES mcp_clients(id) ON DELETE CASCADE,
    title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL CHECK(length(description) BETWEEN 1 AND 8000),
    details TEXT CHECK(details IS NULL OR length(details) <= 8000),
    severity TEXT CHECK(
        (kind = 'bug' AND severity IN ('low', 'medium', 'high', 'critical'))
        OR (kind = 'feature' AND severity IS NULL)
    ),
    priority TEXT CHECK(
        (kind = 'feature' AND priority IN ('low', 'medium', 'high'))
        OR (kind = 'bug' AND priority IS NULL)
    ),
    category TEXT CHECK(category IS NULL OR length(category) BETWEEN 1 AND 120),
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'in_progress', 'resolved', 'dismissed'))
);

CREATE INDEX IF NOT EXISTS feedback_created ON feedback(created_at DESC);

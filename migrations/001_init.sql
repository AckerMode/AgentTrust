-- 001_init.sql: Initial AgentTrust SQLite schema
-- Foreign keys, WAL mode, and busy timeout are enforced by internal/store on every connection.

CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    target_url TEXT NOT NULL,
    target_origin TEXT NOT NULL,
    network_name TEXT,
    profile_version TEXT,
    scanner_version TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'passive',
    status TEXT NOT NULL,
    risk_index INTEGER,
    risk_formula_version TEXT,
    risk_band TEXT,
    critical_present INTEGER NOT NULL DEFAULT 0,
    coverage_percent REAL,
    conformance_status TEXT,
    summary_json TEXT,
    browser_probe_json TEXT,
    retain_raw_artifacts INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    duration_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_origin ON scan_runs(target_origin);
CREATE INDEX IF NOT EXISTS idx_scan_runs_created ON scan_runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_runs_status ON scan_runs(status);

CREATE TABLE IF NOT EXISTS scan_artifacts (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    source_url TEXT NOT NULL,
    final_url TEXT,
    content_sha256 TEXT,
    content_type TEXT,
    byte_length INTEGER,
    http_status INTEGER,
    cors_status TEXT,
    cors_headers_json TEXT,
    etag TEXT,
    last_modified TEXT,
    redirect_chain_json TEXT,
    tls_info_json TEXT,
    duration_ms INTEGER,
    retrieved_at TEXT,
    normalized_json TEXT,
    raw_body TEXT,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_artifacts_scan_id ON scan_artifacts(scan_id);

CREATE TABLE IF NOT EXISTS scan_networks (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    network_name TEXT NOT NULL,
    front_agent TEXT,
    source_artifact_id TEXT,
    metadata_json TEXT,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_networks_scan_id ON scan_networks(scan_id);

CREATE TABLE IF NOT EXISTS scan_agents (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    network_name TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    is_front_agent INTEGER NOT NULL DEFAULT 0,
    node_type TEXT NOT NULL DEFAULT 'agent',
    description TEXT,
    instruction_hash TEXT,
    instruction_redacted TEXT,
    function_schema_json TEXT,
    metadata_json TEXT,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_agents_scan_id ON scan_agents(scan_id);

CREATE TABLE IF NOT EXISTS scan_edges (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    source_node TEXT NOT NULL,
    destination_node TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    source_artifact TEXT,
    source_pointer TEXT,
    capability TEXT,
    is_external INTEGER NOT NULL DEFAULT 0,
    resolved_status TEXT NOT NULL,
    target_origin TEXT,
    metadata_json TEXT,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_edges_scan_id ON scan_edges(scan_id);

CREATE TABLE IF NOT EXISTS scan_capabilities (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    agent_name TEXT,
    capability_name TEXT,
    capability_type TEXT,
    endpoint_origin TEXT,
    effect TEXT,
    schema_json TEXT,
    metadata_json TEXT,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_capabilities_scan_id ON scan_capabilities(scan_id);

CREATE TABLE IF NOT EXISTS scan_findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    affected_resource TEXT,
    source_artifact_id TEXT,
    artifact_url TEXT,
    artifact_hash TEXT,
    json_pointer TEXT,
    evidence_redacted TEXT,
    explanation TEXT,
    potential_impact TEXT,
    preconditions TEXT,
    recommendation TEXT,
    owasp_mappings_json TEXT,
    assessment_kind TEXT NOT NULL DEFAULT 'confirmed',
    exposure_multiplier REAL NOT NULL DEFAULT 1.0,
    points REAL NOT NULL DEFAULT 0.0,
    dedup_key TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_severity ON scan_findings(severity);

CREATE TABLE IF NOT EXISTS scan_rule_results (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_rule_results_scan_id ON scan_rule_results(scan_id);

CREATE TABLE IF NOT EXISTS scan_events (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    stage TEXT,
    message TEXT,
    progress_percent INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_events_scan_id_seq ON scan_events(scan_id, seq);

CREATE TABLE IF NOT EXISTS policy_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0,
    policy_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_simulations (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    policy_profile_id TEXT,
    request_json TEXT NOT NULL,
    decision TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    obligations_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(policy_profile_id) REFERENCES policy_profiles(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_policy_simulations_scan_id ON policy_simulations(scan_id);

CREATE TABLE IF NOT EXISTS detection_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    detection_method TEXT NOT NULL,
    affected_endpoint TEXT,
    supporting_evidence TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    detection_confidence TEXT NOT NULL,
    scanner_rule_id TEXT
);

CREATE TABLE IF NOT EXISTS finding_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    cve_id TEXT,
    current_status TEXT NOT NULL DEFAULT 'open',
    owner_id INTEGER REFERENCES users(id),
    remediation_due_at TEXT,
    risk_acceptance_justification TEXT,
    risk_acceptance_expires_at TEXT,
    false_positive_justification TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS finding_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_record_id INTEGER NOT NULL REFERENCES finding_records(id) ON DELETE CASCADE,
    finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    observed_at TEXT NOT NULL,
    reliable INTEGER NOT NULL DEFAULT 1,
    UNIQUE(finding_record_id, scan_id)
);

CREATE TABLE IF NOT EXISTS finding_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_record_id INTEGER NOT NULL REFERENCES finding_records(id) ON DELETE CASCADE,
    old_status TEXT, new_status TEXT NOT NULL, user_id INTEGER REFERENCES users(id),
    note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_finding_observations_record ON finding_observations(finding_record_id, observed_at);

CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);

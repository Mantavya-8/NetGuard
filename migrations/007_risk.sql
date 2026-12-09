CREATE TABLE IF NOT EXISTS risk_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_record_id INTEGER REFERENCES finding_records(id) ON DELETE CASCADE,
    finding_id INTEGER REFERENCES findings(id) ON DELETE CASCADE,
    score REAL NOT NULL, severity TEXT NOT NULL, model_version TEXT NOT NULL,
    breakdown TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_risk_finding ON risk_assessments(finding_record_id, created_at);

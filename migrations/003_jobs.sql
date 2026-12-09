CREATE TABLE IF NOT EXISTS scan_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    state TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 1,
    timeout_seconds INTEGER NOT NULL DEFAULT 900,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    worker_id TEXT,
    queued_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TEXT,
    heartbeat_at TEXT,
    finished_at TEXT,
    next_attempt_at TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS scan_job_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_state ON scan_jobs(state, next_attempt_at);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_heartbeat ON scan_jobs(state, heartbeat_at);

CREATE INDEX IF NOT EXISTS idx_scan_job_logs_job ON scan_job_logs(job_id, id);

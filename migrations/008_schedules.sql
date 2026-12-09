CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'quick',
    frequency TEXT NOT NULL, next_run_at TEXT, previous_run_at TEXT, enabled INTEGER NOT NULL DEFAULT 1,
    maintenance_start TEXT, maintenance_end TEXT, last_scan_id INTEGER REFERENCES scans(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS schedule_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, schedule_id INTEGER NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
    scan_id INTEGER REFERENCES scans(id), started_at TEXT NOT NULL, status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(enabled, next_run_at);

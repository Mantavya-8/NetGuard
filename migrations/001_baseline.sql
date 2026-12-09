CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'quick', status TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0, progress_message TEXT,
    started_at TEXT,
    completed_at TEXT, error TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host TEXT, port INTEGER, protocol TEXT, service TEXT, product TEXT, version TEXT, cpe TEXT,
    cve_id TEXT, cvss REAL,
    confidence TEXT DEFAULT 'informational', match_source TEXT,
    impact TEXT, recommendation TEXT,
    severity TEXT NOT NULL DEFAULT 'info', title TEXT NOT NULL, description TEXT,
    evidence TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

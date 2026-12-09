CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL, resource_type TEXT, resource_id TEXT, outcome TEXT NOT NULL,
    details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id),
    kind TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL,
    resource_type TEXT, resource_id TEXT, read_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS remediation_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_record_id INTEGER NOT NULL REFERENCES finding_records(id) ON DELETE CASCADE,
    assignee_id INTEGER REFERENCES users(id), due_at TEXT, status TEXT NOT NULL DEFAULT 'open',
    completed_at TEXT, notes TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at);

CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, read_at, created_at);

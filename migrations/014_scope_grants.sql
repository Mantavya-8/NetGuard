CREATE TABLE scope_grants (
    scope_id INTEGER NOT NULL REFERENCES authorized_scopes(id) ON DELETE CASCADE,
    analyst_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    granted_by INTEGER NOT NULL REFERENCES users(id),
    granted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scope_id, analyst_id)
);

CREATE INDEX idx_scope_grants_analyst ON scope_grants(analyst_id);

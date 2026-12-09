import sqlite3


def apply(connection: sqlite3.Connection) -> None:
    connection.execute("CREATE TABLE IF NOT EXISTS roles (name TEXT PRIMARY KEY)")
    connection.executemany(
        "INSERT OR IGNORE INTO roles (name) VALUES (?)",
        [("administrator",), ("security_analyst",), ("viewer",)],
    )
    existing = {row[1] for row in connection.execute("PRAGMA table_info(findings)")}
    for column, definition in {
        "host": "TEXT",
        "cpe": "TEXT",
        "cve_id": "TEXT",
        "cvss": "REAL",
        "confidence": "TEXT",
        "match_source": "TEXT",
        "impact": "TEXT",
        "recommendation": "TEXT",
    }.items():
        if column not in existing:
            connection.execute(
                f"ALTER TABLE findings ADD COLUMN {column} {definition}"
            )
    scan_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(scans)")
    }
    for column, definition in {
        "mode": "TEXT NOT NULL DEFAULT 'quick'",
        "progress": "INTEGER NOT NULL DEFAULT 0",
        "progress_message": "TEXT",
    }.items():
        if column not in scan_columns:
            connection.execute(
                f"ALTER TABLE scans ADD COLUMN {column} {definition}"
            )
    user_columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
    if "role" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'")
    if "owner_id" not in scan_columns:
        connection.execute("ALTER TABLE scans ADD COLUMN owner_id INTEGER REFERENCES users(id)")
    if "scope_id" not in scan_columns:
        connection.execute("ALTER TABLE scans ADD COLUMN scope_id INTEGER")
    connection.execute(
        """CREATE TABLE IF NOT EXISTS authorized_scopes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL REFERENCES users(id),
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            include_subdomains INTEGER NOT NULL DEFAULT 0,
            allow_private INTEGER NOT NULL DEFAULT 0,
            exclusions TEXT NOT NULL DEFAULT '[]',
            approved_ports TEXT,
            expires_at TEXT,
            max_targets INTEGER NOT NULL DEFAULT 1,
            rate_limit REAL NOT NULL DEFAULT 1.0,
            concurrency_limit INTEGER NOT NULL DEFAULT 1,
            notes TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(kind, value)
        )"""
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_scopes_owner ON authorized_scopes(owner_id)")

"""Complete the minimal pre-migration schema without replacing historical rows."""
import sqlite3


def apply(connection: sqlite3.Connection) -> None:
    fields = {
        "users": {},
        "scans": {"started_at": "TEXT", "completed_at": "TEXT", "error": "TEXT"},
        "findings": {
            "port": "INTEGER", "protocol": "TEXT", "service": "TEXT", "product": "TEXT",
            "version": "TEXT", "severity": "TEXT NOT NULL DEFAULT 'info'",
            "description": "TEXT", "evidence": "TEXT",
        },
    }
    for table, columns in fields.items():
        existing = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        for name, definition in columns.items():
            if name not in existing:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
        if "created_at" not in existing:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN created_at TEXT")
            connection.execute(f"UPDATE {table} SET created_at='unknown'")
            connection.execute(
                f"""CREATE TRIGGER stamp_{table} AFTER INSERT ON {table}
                    WHEN NEW.created_at IS NULL BEGIN
                    UPDATE {table} SET created_at=CURRENT_TIMESTAMP WHERE id=NEW.id;
                    END"""
            )

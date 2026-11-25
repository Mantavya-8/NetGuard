from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "instance" / "scanner.db"


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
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
        """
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


def create_scan(target: str, mode: str = "quick") -> int:
    with get_connection() as connection:
        return int(
            connection.execute(
                "INSERT INTO scans (target, mode) VALUES (?, ?)", (target, mode)
            ).lastrowid
        )


def update_scan(scan_id: int, **values: Any) -> None:
    assignments = ", ".join(f"{key} = ?" for key in values)
    with get_connection() as connection:
        connection.execute(
            f"UPDATE scans SET {assignments} WHERE id = ?", (*values.values(), scan_id)
        )


def add_finding(scan_id: int, finding: dict[str, Any]) -> None:
    columns = ["scan_id", *finding.keys()]
    with get_connection() as connection:
        connection.execute(
            f"INSERT INTO findings ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
            (scan_id, *finding.values()),
        )


def get_scan(scan_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        scan = connection.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if scan is None:
            return None
        result = dict(scan)
        result["findings"] = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity DESC, port",
                (scan_id,),
            )
        ]
        return result


def list_scans(limit: int = 20) -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT s.*, COUNT(f.id) AS finding_count FROM scans s "
                "LEFT JOIN findings f ON f.scan_id = s.id GROUP BY s.id ORDER BY s.id DESC LIMIT ?",
                (limit,),
            )
        ]


def dashboard_stats() -> dict[str, Any]:
    with get_connection() as connection:
        counts = connection.execute(
            "SELECT severity, COUNT(*) AS total FROM findings GROUP BY severity"
        ).fetchall()
        cves = connection.execute(
            "SELECT COUNT(DISTINCT cve_id) FROM findings WHERE cve_id IS NOT NULL AND cve_id != ''"
        ).fetchone()[0]
        hosts = connection.execute(
            "SELECT COUNT(DISTINCT host) FROM findings WHERE host IS NOT NULL AND host != ''"
        ).fetchone()[0]
        return {
            "severity": {row["severity"]: row["total"] for row in counts},
            "cves": int(cves),
            "hosts": int(hosts),
        }


def user_count() -> int:
    with get_connection() as connection:
        return int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])


def create_user(username: str, password_hash: str) -> None:
    with get_connection() as connection:
        connection.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )


def get_user(username: str) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None


def import_scan(source: str, target: str, findings: list[dict[str, Any]]) -> int:
    scan_id = create_scan(target, "import")
    update_scan(
        scan_id,
        status="completed",
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        completed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    for finding in findings:
        add_finding(scan_id, finding)
    return scan_id

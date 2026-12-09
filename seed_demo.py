"""Seed an isolated NetGuard demo with fictional assessment history."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from werkzeug.security import generate_password_hash

from database import DB_PATH
from migrations import apply_migrations
from risk import MODEL_VERSION, RiskInputs, score_risk

DEMO_DB_PATH = DB_PATH.with_name("demo.db")
DEMO_PASSWORD = "NetGuard-demo-only"
DEMO_ROLES = {"demo-admin": "administrator", "demo-analyst": "security_analyst", "demo-viewer": "viewer"}

# All addresses come from the documentation-only TEST-NET ranges.
ASSETS = (
    ("192.0.2.10", "Customer portal", "Certificate renewal overdue", 443, 8.2, "high"),
    ("192.0.2.20", "Accounts gateway", "Unsupported application dependency", 443, 9.8, "critical"),
    ("192.0.2.30", "Public status page", "Missing response headers", 443, 4.5, "medium"),
    ("198.51.100.10", "Build runner", "Legacy service configuration", 22, 6.4, "medium"),
    ("198.51.100.20", "Artifact store", "Excessive permission on service account", 443, 8.0, "high"),
    ("198.51.100.30", "Inventory mirror", "Certificate expires this month", 443, 3.1, "low"),
    ("203.0.113.10", "Regional database", "Outdated database release", 5432, 9.0, "critical"),
    ("203.0.113.20", "Reporting host", "Weak TLS configuration", 443, 5.8, "medium"),
    ("203.0.113.30", "Analyst workstation", "Service banner available", 22, 1.2, "info"),
)


def seed_demo(path: Path = DEMO_DB_PATH) -> bool:
    """Create the fictional dataset once and return whether it was seeded."""

    if path.resolve() == DB_PATH.resolve():
        raise ValueError("Choose the separate demo database path.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            tables = {
                name for (name,) in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                )
            }
            if "demo_seed" not in tables:
                if tables:
                    raise ValueError("The demo requires a new SQLite database.")
                connection.execute("CREATE TABLE demo_seed (ready INTEGER NOT NULL DEFAULT 0)")
                connection.execute("INSERT INTO demo_seed DEFAULT VALUES")

        apply_migrations(connection)
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT ready FROM demo_seed").fetchone()[0]:
                return False
            connection.executemany(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                [(name, generate_password_hash(DEMO_PASSWORD), role) for name, role in DEMO_ROLES.items()],
            )
            owner_id = connection.execute("SELECT id FROM users WHERE username = 'demo-viewer'").fetchone()[0]
            now = datetime.now(timezone.utc).replace(microsecond=0)
            for index, asset in enumerate(ASSETS):
                _seed_asset_history(connection, owner_id, index, asset, now)
            connection.execute("UPDATE demo_seed SET ready = 1")
    return True


def _seed_asset_history(
    db: sqlite3.Connection,
    owner_id: int,
    index: int,
    asset: tuple[str, str, str, int, float, str],
    now: datetime,
) -> None:
    host, label, title, port, cvss, severity = asset
    dates = [(now - timedelta(days=days - index)).isoformat() for days in (60, 43, 28, 12)]
    first_seen, last_seen = dates[0], dates[-1]
    criticality = min(5, 2 + round(cvss / 3))
    exposed = int(index < 3)
    result = score_risk(RiskInputs(cvss=cvss, asset_criticality=criticality, internet_exposed=bool(exposed)))
    status = ("open", "in_progress", "pending_verification")[index % 3]

    scope_id = db.execute(
        "INSERT INTO authorized_scopes (owner_id, kind, value, approved_ports, notes) "
        "VALUES (?, 'ip', ?, ?, 'Fictional demo scope') RETURNING id",
        (owner_id, host, json.dumps([port])),
    ).fetchone()[0]
    asset_id = db.execute(
        """INSERT INTO assets (
              asset_uid, identity_key, display_name, primary_ip, owner_id, criticality,
              internet_exposed, first_seen, last_seen, last_successful_scan, risk_level, vulnerability_count
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1) RETURNING id""",
        (f"demo-{index}", f"ip:{host}", label, host, owner_id, criticality, exposed,
         first_seen, last_seen, last_seen, result["severity"]),
    ).fetchone()[0]
    db.execute("INSERT INTO asset_identifiers (asset_id, kind, value) VALUES (?, 'host', ?)", (asset_id, host))
    record_id = db.execute(
        """INSERT INTO finding_records (fingerprint, title, owner_id, current_status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?) RETURNING id""",
        (f"demo-finding-{index}", title, owner_id, status, first_seen, last_seen),
    ).fetchone()[0]

    for observed in dates:
        scan_id = db.execute(
            """INSERT INTO scans (target, mode, status, progress, progress_message, started_at,
                                  completed_at, created_at, owner_id, scope_id)
               VALUES (?, 'quick', 'completed', 100, 'Fictional assessment', ?, ?, ?, ?, ?) RETURNING id""",
            (host, observed, observed, observed, owner_id, scope_id),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO scan_jobs (scan_id, state, attempts, queued_at, started_at, finished_at) "
            "VALUES (?, 'completed', 1, ?, ?, ?)",
            (scan_id, observed, observed, observed),
        )
        db.execute(
            """INSERT INTO asset_services (asset_id, scan_id, host, port, protocol, service, observed_at)
               VALUES (?, ?, ?, ?, 'tcp', ?, ?)""",
            (asset_id, scan_id, host, port, {22: "ssh", 443: "https", 5432: "postgresql"}[port], observed),
        )
        finding_id = db.execute(
            """INSERT INTO findings (scan_id, host, port, protocol, cvss, confidence, severity, title,
                                     description, evidence, match_source, created_at)
               VALUES (?, ?, ?, 'tcp', ?, 'high', ?, ?, ?, ?, 'demo fixture', ?) RETURNING id""",
            (scan_id, host, port, cvss, severity, title,
             f"Fictional assessment of {label}.", "Synthetic evidence for the NetGuard demo.", observed),
        ).fetchone()[0]
        db.execute(
            """INSERT INTO finding_observations (finding_record_id, finding_id, scan_id, observed_at)
               VALUES (?, ?, ?, ?)""",
            (record_id, finding_id, scan_id, observed),
        )
        db.execute(
            """INSERT INTO risk_assessments (finding_record_id, finding_id, score, severity, model_version,
                                             breakdown, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (record_id, finding_id, result["score"], result["severity"], MODEL_VERSION,
             json.dumps(result["breakdown"]), observed),
        )

    if status != "open":
        db.execute(
            """INSERT INTO finding_status_history (finding_record_id, old_status, new_status, user_id, note, created_at)
               VALUES (?, 'open', ?, ?, 'Sample triage update', ?)""",
            (record_id, status, owner_id, last_seen),
        )
        db.execute(
            """INSERT INTO remediation_tasks (finding_record_id, assignee_id, due_at, notes, created_at)
               VALUES (?, ?, ?, 'Review sample finding with the service owner.', ?)""",
            (record_id, owner_id, (now + timedelta(days=7 + index)).isoformat(), last_seen),
        )


if __name__ == "__main__":
    seed_demo()
    print(f"Demo dataset ready at {DEMO_DB_PATH}")

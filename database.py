from __future__ import annotations

import sqlite3
import json
import uuid
import hashlib
import ipaddress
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
        connection.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)")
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
        if "role" not in {row[1] for row in connection.execute("PRAGMA table_info(users)")}:  # pragma: no cover
            raise RuntimeError("Unable to add user role column")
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
        connection.executescript(
            """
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
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_uid TEXT NOT NULL UNIQUE,
                identity_key TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                hostname TEXT,
                domain_name TEXT,
                primary_ip TEXT,
                mac_address TEXT,
                os_name TEXT,
                os_confidence TEXT,
                owner TEXT,
                department TEXT,
                asset_group TEXT,
                tags TEXT NOT NULL DEFAULT '[]',
                criticality INTEGER NOT NULL DEFAULT 3,
                internet_exposed INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_successful_scan TEXT,
                vulnerability_count INTEGER NOT NULL DEFAULT 0,
                risk_level TEXT NOT NULL DEFAULT 'unknown',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS asset_identifiers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                UNIQUE(kind, value)
            );
            CREATE TABLE IF NOT EXISTS asset_services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                host TEXT, port INTEGER, protocol TEXT, service TEXT,
                product TEXT, version TEXT, cpe TEXT, observed_at TEXT NOT NULL,
                UNIQUE(asset_id, scan_id, port, protocol, service)
            );
            CREATE TABLE IF NOT EXISTS detection_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
                detection_method TEXT NOT NULL,
                affected_endpoint TEXT,
                supporting_evidence TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                detection_confidence TEXT NOT NULL,
                scanner_rule_id TEXT
            );
            CREATE TABLE IF NOT EXISTS finding_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                cve_id TEXT,
                current_status TEXT NOT NULL DEFAULT 'open',
                owner_id INTEGER REFERENCES users(id),
                remediation_due_at TEXT,
                risk_acceptance_justification TEXT,
                risk_acceptance_expires_at TEXT,
                false_positive_justification TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS finding_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_record_id INTEGER NOT NULL REFERENCES finding_records(id) ON DELETE CASCADE,
                finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                observed_at TEXT NOT NULL,
                reliable INTEGER NOT NULL DEFAULT 1,
                UNIQUE(finding_record_id, scan_id)
            );
            CREATE TABLE IF NOT EXISTS finding_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_record_id INTEGER NOT NULL REFERENCES finding_records(id) ON DELETE CASCADE,
                old_status TEXT, new_status TEXT NOT NULL, user_id INTEGER REFERENCES users(id),
                note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS cve_intelligence (
                cve_id TEXT PRIMARY KEY, description TEXT, cvss REAL, cvss_vector TEXT,
                cwe TEXT, affected_products TEXT NOT NULL DEFAULT '[]', references_json TEXT NOT NULL DEFAULT '[]',
                published_at TEXT, modified_at TEXT, fetched_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cpe_intelligence_cache (
                cpe TEXT PRIMARY KEY, cve_id TEXT, cvss REAL, fetched_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS epss_intelligence (
                cve_id TEXT PRIMARY KEY, score REAL, percentile REAL, score_date TEXT, fetched_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kev_intelligence (
                cve_id TEXT PRIMARY KEY, date_added TEXT, required_action TEXT, due_date TEXT,
                ransomware_use TEXT, fetched_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS risk_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_record_id INTEGER REFERENCES finding_records(id) ON DELETE CASCADE,
                finding_id INTEGER REFERENCES findings(id) ON DELETE CASCADE,
                score REAL NOT NULL, severity TEXT NOT NULL, model_version TEXT NOT NULL,
                breakdown TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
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
            CREATE INDEX IF NOT EXISTS idx_assets_risk ON assets(risk_level, criticality);
            CREATE INDEX IF NOT EXISTS idx_asset_services_asset ON asset_services(asset_id, observed_at);
            CREATE INDEX IF NOT EXISTS idx_finding_observations_record ON finding_observations(finding_record_id, observed_at);
            CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);
            CREATE INDEX IF NOT EXISTS idx_risk_finding ON risk_assessments(finding_record_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(enabled, next_run_at);
            CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at);
            CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, read_at, created_at);
            """
        )
        asset_columns = {row[1] for row in connection.execute("PRAGMA table_info(assets)")}
        if "owner_id" not in asset_columns:
            connection.execute("ALTER TABLE assets ADD COLUMN owner_id INTEGER REFERENCES users(id)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_assets_owner ON assets(owner_id)")
        # Version 2 is additive and safe for legacy scan rows. Legacy rows are
        # intentionally not queued because their prior execution is unknown.
        connection.execute("INSERT OR IGNORE INTO schema_version(version) VALUES (2)")
        # Version 10 records the additive owner boundary used by NetGuard 2.1
        # APIs. Existing rows remain readable and are never deleted.
        for version in range(3, 11):
            connection.execute("INSERT OR IGNORE INTO schema_version(version) VALUES (?)", (version,))


def create_scan(target: str, mode: str = "quick", owner_id: int | None = None, scope_id: int | None = None) -> int:
    with get_connection() as connection:
        scan_id = int(
            connection.execute(
                "INSERT INTO scans (target, mode, owner_id, scope_id) VALUES (?, ?, ?, ?)",
                (target, mode, owner_id, scope_id),
            ).lastrowid
        )
        connection.execute("INSERT INTO scan_jobs (scan_id) VALUES (?)", (scan_id,))
        return scan_id


JOB_STATES = {"queued", "running", "completed", "failed", "cancelled", "partially_completed"}


def get_job(job_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
        return dict(row) if row else None


def get_job_for_scan(scan_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM scan_jobs WHERE scan_id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None


def claim_next_job(worker_id: str | None = None) -> dict[str, Any] | None:
    worker_id = worker_id or str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """SELECT * FROM scan_jobs
               WHERE state = 'queued' AND cancel_requested = 0
                 AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
               ORDER BY queued_at, id LIMIT 1""", (now,)
        ).fetchone()
        if row is None:
            connection.commit()
            return None
        connection.execute(
            """UPDATE scan_jobs
               SET state = 'running', attempts = attempts + 1, worker_id = ?,
                   started_at = COALESCE(started_at, ?), heartbeat_at = ?
               WHERE id = ? AND state = 'queued'""",
            (worker_id, now, now, row["id"]),
        )
        connection.execute(
            "UPDATE scans SET status = 'running', started_at = COALESCE(started_at, ?), progress_message = ? WHERE id = ?",
            (now, "Claimed by scan worker", row["scan_id"]),
        )
        claimed = connection.execute("SELECT * FROM scan_jobs WHERE id = ?", (row["id"],)).fetchone()
        connection.commit()
        return dict(claimed)


def heartbeat_job(job_id: int) -> None:
    with get_connection() as connection:
        connection.execute(
            "UPDATE scan_jobs SET heartbeat_at = ? WHERE id = ? AND state = 'running'",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), job_id),
        )


def request_job_cancel(scan_id: int) -> bool:
    with get_connection() as connection:
        result = connection.execute(
            "UPDATE scan_jobs SET cancel_requested = 1 WHERE scan_id = ? AND state IN ('queued', 'running')",
            (scan_id,),
        )
        if result.rowcount:
            connection.execute(
                "UPDATE scans SET status = 'cancelled', completed_at = ? WHERE id = ? AND status IN ('queued', 'running')",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), scan_id),
            )
        return bool(result.rowcount)


def is_job_cancel_requested(job_id: int) -> bool:
    with get_connection() as connection:
        row = connection.execute("SELECT cancel_requested FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
        return bool(row and row[0])


def finish_job(job_id: int, state: str, error: str | None = None) -> None:
    if state not in JOB_STATES - {"queued", "running"}:
        raise ValueError("Invalid terminal job state")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with get_connection() as connection:
        job = connection.execute("SELECT scan_id FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
        if not job:
            return
        connection.execute(
            "UPDATE scan_jobs SET state = ?, finished_at = ?, heartbeat_at = ?, last_error = ? WHERE id = ?",
            (state, now, now, error, job_id),
        )
        scan_state = "cancelled" if state == "cancelled" else state
        connection.execute(
            "UPDATE scans SET status = ?, completed_at = COALESCE(completed_at, ?), error = COALESCE(?, error) WHERE id = ?",
            (scan_state, now, error, job["scan_id"]),
        )


def log_job(job_id: int, message: str, level: str = "info") -> None:
    with get_connection() as connection:
        connection.execute("INSERT INTO scan_job_logs (job_id, level, message) VALUES (?, ?, ?)", (job_id, level, message))


def requeue_job(job_id: int, error: str) -> bool:
    with get_connection() as connection:
        result = connection.execute(
            """UPDATE scan_jobs SET state = 'queued', worker_id = NULL,
               heartbeat_at = NULL, next_attempt_at = NULL, last_error = ?
               WHERE id = ? AND state = 'running' AND attempts < max_attempts""",
            (error, job_id),
        )
        if result.rowcount:
            row = connection.execute("SELECT scan_id FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
            if row:
                connection.execute("UPDATE scans SET status = 'queued', error = ? WHERE id = ?", (error, row["scan_id"]))
        return bool(result.rowcount)


def list_jobs(limit: int = 50) -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT j.*, s.target, s.mode, s.owner_id FROM scan_jobs j JOIN scans s ON s.id = j.scan_id ORDER BY j.id DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        )]


def recover_stale_jobs(stale_after_seconds: int = 180) -> int:
    cutoff = datetime.now(timezone.utc).timestamp() - stale_after_seconds
    recovered = 0
    with get_connection() as connection:
        rows = connection.execute("SELECT id, scan_id, heartbeat_at FROM scan_jobs WHERE state = 'running'").fetchall()
        for row in rows:
            try:
                heartbeat = datetime.fromisoformat(row["heartbeat_at"]).timestamp()
            except (TypeError, ValueError):
                heartbeat = 0
            if heartbeat >= cutoff:
                continue
            connection.execute("UPDATE scan_jobs SET state = 'queued', worker_id = NULL, heartbeat_at = NULL, next_attempt_at = NULL, last_error = ? WHERE id = ?", ("Recovered stale worker job", row["id"]))
            connection.execute("UPDATE scans SET status = 'queued', error = NULL WHERE id = ?", (row["scan_id"],))
            recovered += 1
    return recovered


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _asset_identity(host: str, target: str) -> tuple[str, str]:
    value = (host or target or "unknown").strip().lower().rstrip(".")
    try:
        value = ipaddress.ip_address(value).compressed
        return f"ip:{value}", value
    except ValueError:
        return f"host:{value}", value


def finding_fingerprint(finding: dict[str, Any]) -> str:
    parts = (
        str(finding.get("host", "")).strip().lower(),
        str(finding.get("port", "")),
        str(finding.get("protocol", "tcp")).strip().lower(),
        str(finding.get("cve_id", "")).strip().upper(),
        str(finding.get("title", "")).strip().lower(),
    )
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _get_or_create_asset(connection: sqlite3.Connection, host: str, target: str, observed_at: str, owner_id: int | None = None) -> dict[str, Any]:
    identity_key, display_name = _asset_identity(host, target)
    row = connection.execute("SELECT * FROM assets WHERE identity_key = ?", (identity_key,)).fetchone()
    if row:
        connection.execute("UPDATE assets SET last_seen = ?, owner_id = COALESCE(owner_id, ?), updated_at = ? WHERE id = ?", (observed_at, owner_id, observed_at, row["id"]))
        return dict(connection.execute("SELECT * FROM assets WHERE id = ?", (row["id"],)).fetchone())
    uid = hashlib.sha256(identity_key.encode("utf-8")).hexdigest()[:32]
    connection.execute(
        """INSERT INTO assets (asset_uid, identity_key, display_name, hostname, primary_ip, owner_id, first_seen, last_seen)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (uid, identity_key, display_name, display_name if not display_name.replace(".", "").isdigit() else None,
         display_name if identity_key.startswith("ip:") else None, owner_id, observed_at, observed_at),
    )
    asset_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
    connection.execute("INSERT OR IGNORE INTO asset_identifiers (asset_id, kind, value) VALUES (?, ?, ?)", (asset_id, "host", display_name))
    return dict(connection.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone())


def sync_scan_inventory(scan_id: int) -> int:
    """Persist assets, services, findings, and redacted detection evidence for a scan."""
    observed_at = _now()
    created = 0
    risk_inputs: list[tuple[int, int, Any]] = []
    with get_connection() as connection:
        scan = connection.execute("SELECT target, owner_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return 0
        target = str(scan["target"])
        rows = connection.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        for row in rows:
            finding = dict(row)
            asset = _get_or_create_asset(connection, str(finding.get("host") or target), target, observed_at, scan["owner_id"])
            if finding.get("port"):
                connection.execute(
                    """INSERT OR IGNORE INTO asset_services
                       (asset_id, scan_id, host, port, protocol, service, product, version, cpe, observed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (asset["id"], scan_id, finding.get("host"), finding.get("port"), finding.get("protocol"), finding.get("service"), finding.get("product"), finding.get("version"), finding.get("cpe"), observed_at),
                )
            fingerprint = finding_fingerprint(finding)
            record = connection.execute("SELECT * FROM finding_records WHERE fingerprint = ?", (fingerprint,)).fetchone()
            if not record:
                connection.execute("INSERT INTO finding_records (fingerprint, title, cve_id) VALUES (?, ?, ?)", (fingerprint, finding.get("title", "Finding"), finding.get("cve_id") or None))
                record = connection.execute("SELECT * FROM finding_records WHERE fingerprint = ?", (fingerprint,)).fetchone()
                created += 1
            observation = connection.execute(
                "INSERT OR IGNORE INTO finding_observations (finding_record_id, finding_id, scan_id, observed_at, reliable) VALUES (?, ?, ?, ?, ?)",
                (record["id"], finding["id"], scan_id, observed_at, int(finding.get("confidence") in {"confirmed", "high"})),
            )
            if observation.rowcount:
                connection.execute(
                    "INSERT OR IGNORE INTO detection_evidence (finding_id, detection_method, affected_endpoint, supporting_evidence, detected_at, detection_confidence, scanner_rule_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (finding["id"], finding.get("match_source") or "scanner observation", f"{finding.get('host', target)}:{finding.get('port', '')}", str(finding.get("evidence") or "")[:4000], observed_at, finding.get("confidence") or "informational", finding.get("match_source")),
                )
                if record["current_status"] == "fixed":
                    connection.execute("UPDATE finding_records SET current_status = 'reopened', updated_at = ? WHERE id = ?", (observed_at, record["id"]))
                    connection.execute("INSERT INTO finding_status_history (finding_record_id, old_status, new_status, note) VALUES (?, ?, 'reopened', ?)", (record["id"], "fixed", "Reliable recurrence observed in a later scan"))
                try:
                    from risk import RiskInputs
                    epss_score = kev_present = None
                    if finding.get("cve_id"):
                        epss_row = connection.execute("SELECT score FROM epss_intelligence WHERE cve_id = ?", (str(finding["cve_id"]).upper(),)).fetchone()
                        kev_row = connection.execute("SELECT 1 FROM kev_intelligence WHERE cve_id = ?", (str(finding["cve_id"]).upper(),)).fetchone()
                        epss_score = float(epss_row[0]) if epss_row else None
                        kev_present = bool(kev_row) if kev_row is not None else None
                    risk_inputs.append((record["id"], finding["id"], RiskInputs(cvss=finding.get("cvss"), epss=epss_score, asset_criticality=asset.get("criticality"), kev=kev_present, internet_exposed=bool(asset.get("internet_exposed")))))
                except (TypeError, ValueError):
                    continue
        connection.execute(
            """UPDATE assets SET last_successful_scan = ?, vulnerability_count = (
                SELECT COUNT(*) FROM finding_observations fo JOIN finding_records fr ON fr.id = fo.finding_record_id
                WHERE fo.scan_id = ? AND fr.current_status IN ('open', 'in_progress', 'pending_verification', 'reopened')
            ), updated_at = ? WHERE id IN (SELECT DISTINCT a.id FROM assets a JOIN asset_services s ON s.asset_id = a.id WHERE s.scan_id = ?)""",
            (observed_at, scan_id, observed_at, scan_id),
        )
    from risk import persist_risk_assessment
    for record_id, finding_id, inputs in risk_inputs:
        result = persist_risk_assessment(record_id, finding_id, inputs)
        if result.get("severity") == "critical" or inputs.kev is True:
            with get_connection() as connection:
                recipients = [row[0] for row in connection.execute("SELECT id FROM users WHERE role IN ('administrator', 'security_analyst')")]
            for recipient in recipients:
                create_notification(recipient, "critical_finding" if result.get("severity") == "critical" else "kev_finding", "Priority finding detected", f"Finding record {record_id} requires review.", "finding", str(record_id))
    return created


def backfill_inventory() -> int:
    with get_connection() as connection:
        scan_ids = [row[0] for row in connection.execute("SELECT id FROM scans WHERE status = 'completed' ORDER BY id")]
    return sum(sync_scan_inventory(scan_id) for scan_id in scan_ids)


VALID_FINDING_STATUSES = {"open", "in_progress", "pending_verification", "fixed", "risk_accepted", "false_positive", "reopened"}
VALID_STATUS_TRANSITIONS = {
    "open": VALID_FINDING_STATUSES - {"open"},
    "reopened": VALID_FINDING_STATUSES - {"reopened"},
    "in_progress": VALID_FINDING_STATUSES - {"in_progress"},
    "pending_verification": VALID_FINDING_STATUSES - {"pending_verification"},
    "fixed": {"reopened", "open", "risk_accepted"},
    "risk_accepted": {"open", "reopened", "fixed"},
    "false_positive": {"open", "reopened"},
}


def set_finding_status(record_id: int, new_status: str, user_id: int | None = None, note: str = "") -> None:
    if new_status not in VALID_FINDING_STATUSES:
        raise ValueError("Invalid finding status")
    with get_connection() as connection:
        row = connection.execute("SELECT current_status FROM finding_records WHERE id = ?", (record_id,)).fetchone()
        if not row:
            raise ValueError("Finding record not found")
        old_status = row["current_status"]
        if new_status != old_status and new_status not in VALID_STATUS_TRANSITIONS.get(old_status, set()):
            raise ValueError(f"Invalid finding transition: {old_status} to {new_status}")
        connection.execute("UPDATE finding_records SET current_status = ?, updated_at = ? WHERE id = ?", (new_status, _now(), record_id))
        if new_status != old_status:
            connection.execute("INSERT INTO finding_status_history (finding_record_id, old_status, new_status, user_id, note) VALUES (?, ?, ?, ?, ?)", (record_id, old_status, new_status, user_id, note))


def list_finding_records(limit: int = 100, status: str | None = None, owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT * FROM finding_records"
        params: tuple[Any, ...] = ()
        filters: list[str] = []
        if status:
            filters.append("current_status = ?")
            params = (status,)
        if owner_id is not None:
            filters.append("EXISTS (SELECT 1 FROM finding_observations fo JOIN scans s ON s.id = fo.scan_id WHERE fo.finding_record_id = finding_records.id AND s.owner_id = ?)")
            params = (*params, owner_id)
        if filters:
            query += " WHERE " + " AND ".join(filters)
        query += " ORDER BY updated_at DESC LIMIT ?"
        return [dict(row) for row in connection.execute(query, (*params, max(1, min(limit, 500))))]


def list_risk_assessments(limit: int = 100, owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT ra.*, fr.title, fr.cve_id FROM risk_assessments ra LEFT JOIN finding_records fr ON fr.id = ra.finding_record_id"
        params: tuple[Any, ...] = ()
        if owner_id is not None:
            query += " WHERE EXISTS (SELECT 1 FROM finding_observations fo JOIN scans s ON s.id = fo.scan_id WHERE fo.finding_record_id = ra.finding_record_id AND s.owner_id = ?)"
            params = (owner_id,)
        query += " ORDER BY ra.created_at DESC LIMIT ?"
        return [dict(row) for row in connection.execute(query, (*params, max(1, min(limit, 500))))]


def finding_record_access(record_id: int, user_id: int, role: str) -> bool:
    with get_connection() as connection:
        if role == "administrator":
            row = connection.execute("SELECT 1 FROM finding_records WHERE id = ?", (record_id,)).fetchone()
        else:
            row = connection.execute("SELECT 1 FROM finding_records fr JOIN finding_observations fo ON fo.finding_record_id = fr.id JOIN scans s ON s.id = fo.scan_id WHERE fr.id = ? AND s.owner_id = ?", (record_id, user_id)).fetchone()
        return bool(row)


def remediation_access(task_id: int, user_id: int, role: str) -> bool:
    with get_connection() as connection:
        if role == "administrator":
            row = connection.execute("SELECT 1 FROM remediation_tasks WHERE id = ?", (task_id,)).fetchone()
        else:
            row = connection.execute("SELECT 1 FROM remediation_tasks rt JOIN finding_observations fo ON fo.finding_record_id = rt.finding_record_id JOIN scans s ON s.id = fo.scan_id WHERE rt.id = ? AND (s.owner_id = ? OR rt.assignee_id = ?)", (task_id, user_id, user_id)).fetchone()
        return bool(row)


def list_remediation_tasks(limit: int = 100, owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT rt.*, fr.title FROM remediation_tasks rt JOIN finding_records fr ON fr.id = rt.finding_record_id"
        params: tuple[Any, ...] = ()
        if owner_id is not None:
            query += " WHERE EXISTS (SELECT 1 FROM finding_observations fo JOIN scans s ON s.id = fo.scan_id WHERE fo.finding_record_id = rt.finding_record_id AND s.owner_id = ?)"
            params = (owner_id,)
        query += " ORDER BY rt.due_at IS NULL, rt.due_at LIMIT ?"
        return [dict(row) for row in connection.execute(query, (*params, max(1, min(limit, 500))))]


def compare_scans(first_scan_id: int, second_scan_id: int) -> dict[str, Any]:
    with get_connection() as connection:
        def fingerprints(scan_id: int) -> set[str]:
            return {row[0] for row in connection.execute("SELECT fr.fingerprint FROM finding_records fr JOIN finding_observations fo ON fo.finding_record_id = fr.id WHERE fo.scan_id = ?", (scan_id,))}
        first, second = fingerprints(first_scan_id), fingerprints(second_scan_id)
        return {"new": sorted(second - first), "existing": sorted(first & second), "not_observed": sorted(first - second), "first_scan_id": first_scan_id, "second_scan_id": second_scan_id}


def audit_event(user_id: int | None, action: str, resource_type: str | None, resource_id: str | None, outcome: str, details: str = "") -> None:
    with get_connection() as connection:
        connection.execute("INSERT INTO audit_events (user_id, action, resource_type, resource_id, outcome, details) VALUES (?, ?, ?, ?, ?, ?)", (user_id, action, resource_type, resource_id, outcome, details[:4000]))


def create_notification(user_id: int | None, kind: str, title: str, message: str, resource_type: str | None = None, resource_id: str | None = None) -> int:
    with get_connection() as connection:
        row = connection.execute("INSERT INTO notifications (user_id, kind, title, message, resource_type, resource_id) VALUES (?, ?, ?, ?, ?, ?) RETURNING id", (user_id, kind, title, message, resource_type, resource_id)).fetchone()
        notification_id = int(row[0])
    from notifications import send_email_notification
    send_email_notification(title, message)
    return notification_id


def list_notifications(user_id: int, unread_only: bool = False) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT * FROM notifications WHERE user_id IS NULL OR user_id = ?"
        params: list[Any] = [user_id]
        if unread_only:
            query += " AND read_at IS NULL"
        query += " ORDER BY created_at DESC LIMIT 100"
        return [dict(row) for row in connection.execute(query, params)]


def create_schedule(owner_id: int, name: str, target: str, mode: str, frequency: str, next_run_at: str, maintenance_start: str | None = None, maintenance_end: str | None = None) -> int:
    if frequency not in {"once", "daily", "weekly", "monthly"}:
        raise ValueError("Unsupported schedule frequency")
    with get_connection() as connection:
        row = connection.execute("INSERT INTO schedules (owner_id, name, target, mode, frequency, next_run_at, maintenance_start, maintenance_end) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id", (owner_id, name.strip()[:120], target, mode, frequency, next_run_at, maintenance_start, maintenance_end)).fetchone()
        return int(row[0])


def list_schedules(owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        if owner_id is None:
            rows = connection.execute("SELECT * FROM schedules ORDER BY next_run_at")
        else:
            rows = connection.execute("SELECT * FROM schedules WHERE owner_id = ? ORDER BY next_run_at", (owner_id,))
        return [dict(row) for row in rows]


def due_schedules(now: str | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM schedules WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at", (now or _now(),))
        return [dict(row) for row in rows]


def update_schedule_run(schedule_id: int, next_run_at: str | None, scan_id: int | None, status: str) -> None:
    with get_connection() as connection:
        connection.execute("UPDATE schedules SET previous_run_at = ?, next_run_at = ?, last_scan_id = ? WHERE id = ?", (_now(), next_run_at, scan_id, schedule_id))
        connection.execute("INSERT INTO schedule_executions (schedule_id, scan_id, started_at, status) VALUES (?, ?, ?, ?)", (schedule_id, scan_id, _now(), status))


def update_asset(asset_id: int, **values: Any) -> None:
    allowed = {"display_name", "hostname", "domain_name", "mac_address", "os_name", "os_confidence", "owner", "department", "asset_group", "tags", "criticality", "internet_exposed", "risk_level"}
    if not values or any(key not in allowed for key in values):
        raise ValueError("Invalid asset update")
    assignments = ", ".join(f"{key} = ?" for key in values)
    with get_connection() as connection:
        connection.execute(f"UPDATE assets SET {assignments}, updated_at = ? WHERE id = ?", (*values.values(), _now(), asset_id))


def create_remediation(finding_record_id: int, assignee_id: int | None, due_at: str | None, notes: str = "") -> int:
    with get_connection() as connection:
        row = connection.execute("INSERT INTO remediation_tasks (finding_record_id, assignee_id, due_at, notes) VALUES (?, ?, ?, ?) RETURNING id", (finding_record_id, assignee_id, due_at, notes[:4000])).fetchone()
        return int(row[0])


def update_remediation(task_id: int, status: str, notes: str = "") -> None:
    if status not in {"open", "in_progress", "completed", "cancelled"}:
        raise ValueError("Invalid remediation status")
    completed = _now() if status == "completed" else None
    with get_connection() as connection:
        connection.execute("UPDATE remediation_tasks SET status = ?, completed_at = ?, notes = ? WHERE id = ?", (status, completed, notes[:4000], task_id))


def remediation_metrics(owner_id: int | None = None) -> dict[str, Any]:
    with get_connection() as connection:
        filter_sql = "" if owner_id is None else " AND EXISTS (SELECT 1 FROM finding_observations fo JOIN scans s ON s.id = fo.scan_id WHERE fo.finding_record_id = remediation_tasks.finding_record_id AND s.owner_id = ?)"
        params: tuple[Any, ...] = (_now(),) if owner_id is None else (_now(), owner_id)
        total, completed, overdue = connection.execute("SELECT COUNT(*), SUM(status = 'completed'), SUM(status != 'completed' AND due_at IS NOT NULL AND due_at < ? ) FROM remediation_tasks WHERE 1=1" + filter_sql, params).fetchone()
        return {"total": int(total or 0), "completed": int(completed or 0), "overdue": int(overdue or 0), "completion_rate": round((completed or 0) / total * 100, 2) if total else 0.0}


def list_audit_events(limit: int = 100) -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [dict(row) for row in connection.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),))]


def list_assets(limit: int = 100, search: str = "", owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT * FROM assets"
        params: list[Any] = []
        filters: list[str] = []
        if owner_id is not None:
            filters.append("owner_id = ?")
            params.append(owner_id)
        if search.strip():
            filters.append("(display_name LIKE ? OR hostname LIKE ? OR primary_ip LIKE ?)")
            term = f"%{search.strip()}%"
            params.extend([term, term, term])
        if filters:
            query += " WHERE " + " AND ".join(filters)
        query += " ORDER BY risk_level DESC, criticality DESC, display_name LIMIT ?"
        params.append(max(1, min(limit, 500)))
        return [dict(row) for row in connection.execute(query, params)]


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


def list_scans(limit: int = 20, owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = (
            "SELECT s.*, COUNT(f.id) AS finding_count FROM scans s "
            "LEFT JOIN findings f ON f.scan_id = s.id "
        )
        params: tuple[Any, ...]
        if owner_id is None:
            query += "GROUP BY s.id ORDER BY s.id DESC LIMIT ?"
            params = (limit,)
        else:
            query += "WHERE s.owner_id = ? GROUP BY s.id ORDER BY s.id DESC LIMIT ?"
            params = (owner_id, limit)
        return [dict(row) for row in connection.execute(query, params)]


def dashboard_stats(owner_id: int | None = None) -> dict[str, Any]:
    with get_connection() as connection:
        finding_filter = "" if owner_id is None else " WHERE EXISTS (SELECT 1 FROM scans s WHERE s.id = findings.scan_id AND s.owner_id = ?)"
        params: tuple[Any, ...] = () if owner_id is None else (owner_id,)
        counts = connection.execute(
            "SELECT severity, COUNT(*) AS total FROM findings" + finding_filter + " GROUP BY severity", params
        ).fetchall()
        cve_filter = "" if owner_id is None else " AND EXISTS (SELECT 1 FROM scans s WHERE s.id = findings.scan_id AND s.owner_id = ?)"
        cves = connection.execute(
            "SELECT COUNT(DISTINCT cve_id) FROM findings WHERE cve_id IS NOT NULL AND cve_id != ''" + cve_filter, params
        ).fetchone()[0]
        hosts = connection.execute(
            "SELECT COUNT(DISTINCT host) FROM findings WHERE host IS NOT NULL AND host != ''" + cve_filter, params
        ).fetchone()[0]
        return {
            "severity": {row["severity"]: row["total"] for row in counts},
            "cves": int(cves),
            "hosts": int(hosts),
        }


def dashboard_metrics(owner_id: int | None = None) -> dict[str, Any]:
    with get_connection() as connection:
        owner_filter = "" if owner_id is None else " WHERE owner_id = ?"
        owner_params: tuple[Any, ...] = () if owner_id is None else (owner_id,)
        assets = connection.execute("SELECT COUNT(*) FROM assets" + owner_filter, owner_params).fetchone()[0]
        observation_filter = "" if owner_id is None else " AND EXISTS (SELECT 1 FROM finding_observations fo JOIN scans s ON s.id = fo.scan_id WHERE fo.finding_record_id = finding_records.id AND s.owner_id = ?)"
        observation_params: tuple[Any, ...] = () if owner_id is None else (owner_id,)
        open_findings = connection.execute("SELECT COUNT(*) FROM finding_records WHERE current_status IN ('open', 'in_progress', 'pending_verification', 'reopened')" + observation_filter, observation_params).fetchone()[0]
        critical = connection.execute("SELECT COUNT(*) FROM finding_records WHERE current_status IN ('open', 'in_progress', 'pending_verification', 'reopened') AND id IN (SELECT finding_record_id FROM risk_assessments WHERE severity = 'critical')" + observation_filter, observation_params).fetchone()[0]
        high_assets = connection.execute("SELECT COUNT(*) FROM assets WHERE risk_level IN ('high', 'critical')" + (" AND owner_id = ?" if owner_id is not None else ""), owner_params).fetchone()[0]
        scans = connection.execute("SELECT SUM(status = 'completed'), SUM(status = 'failed') FROM scans" + (" WHERE owner_id = ?" if owner_id is not None else ""), owner_params).fetchone()
        return {"assets": int(assets), "open_vulnerabilities": int(open_findings), "critical_vulnerabilities": int(critical), "high_risk_assets": int(high_assets), "completed_scans": int(scans[0] or 0), "failed_scans": int(scans[1] or 0)}


def user_count() -> int:
    with get_connection() as connection:
        return int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])


def create_user(username: str, password_hash: str) -> None:
    with get_connection() as connection:
        connection.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )


def create_user_with_role(username: str, password_hash: str, role: str = "viewer") -> int:
    if role not in {"administrator", "security_analyst", "viewer"}:
        raise ValueError("Invalid role")
    with get_connection() as connection:
        row = connection.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?) RETURNING id",
            (username, password_hash, role),
        ).fetchone()
        return int(row[0])


def get_user(username: str) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [dict(row) for row in connection.execute("SELECT id, username, role, created_at FROM users ORDER BY id")]


def update_user_role(user_id: int, role: str) -> None:
    if role not in {"administrator", "security_analyst", "viewer"}:
        raise ValueError("Invalid role")
    with get_connection() as connection:
        connection.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def create_scope(owner_id: int, *, kind: str, value: str, include_subdomains: bool = False,
                allow_private: bool = False, exclusions: list[dict[str, str]] | None = None,
                approved_ports: list[int] | None = None, expires_at: str | None = None,
                max_targets: int = 1, rate_limit: float = 1.0, concurrency_limit: int = 1,
                notes: str = "") -> int:
    with get_connection() as connection:
        row = connection.execute(
            """INSERT INTO authorized_scopes
            (owner_id, kind, value, include_subdomains, allow_private, exclusions,
             approved_ports, expires_at, max_targets, rate_limit, concurrency_limit, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id""",
            (owner_id, kind, value, int(include_subdomains), int(allow_private),
             json.dumps(exclusions or []), json.dumps(approved_ports) if approved_ports else None,
             expires_at, max_targets, rate_limit, concurrency_limit, notes),
        ).fetchone()
        return int(row[0])


def list_scopes(owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        if owner_id is None:
            rows = connection.execute("SELECT * FROM authorized_scopes ORDER BY id DESC")
        else:
            rows = connection.execute("SELECT * FROM authorized_scopes WHERE owner_id = ? ORDER BY id DESC", (owner_id,))
        return [dict(row) for row in rows]


def get_scope(scope_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM authorized_scopes WHERE id = ?", (scope_id,)).fetchone()
        return dict(row) if row else None


def update_scope(scope_id: int, owner_id: int, **values: Any) -> None:
    allowed = {"expires_at", "notes", "exclusions", "approved_ports", "max_targets", "rate_limit", "concurrency_limit"}
    if not values or any(key not in allowed for key in values):
        raise ValueError("Invalid scope update")
    assignments = ", ".join(f"{key} = ?" for key in values)
    with get_connection() as connection:
        connection.execute(f"UPDATE authorized_scopes SET {assignments} WHERE id = ? AND owner_id = ?", (*values.values(), scope_id, owner_id))


def scopes_for_user(user_id: int) -> list[dict[str, Any]]:
    return list_scopes(user_id)


def import_scan(source: str, target: str, findings: list[dict[str, Any]], owner_id: int | None = None) -> int:
    scan_id = create_scan(target, "import", owner_id)
    update_scan(
        scan_id,
        status="completed",
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        completed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    for finding in findings:
        add_finding(scan_id, finding)
    job = get_job_for_scan(scan_id)
    if job:
        finish_job(int(job["id"]), "completed")
    sync_scan_inventory(scan_id)
    return scan_id

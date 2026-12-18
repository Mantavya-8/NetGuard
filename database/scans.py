"""SQLite operations for scans."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from redaction import safe_finding
from . import get_connection
from .jobs import check_lease
from .findings import insert_finding
from .inventory import write_inventory, notify_inventory


def create_scan(target: str, mode: str = "quick", owner_id: int | None = None, scope_id: int | None = None) -> int:
    with get_connection() as connection:
        row = connection.execute(
            "INSERT INTO scans (target, mode, owner_id, scope_id) VALUES (?, ?, ?, ?) RETURNING id",
            (target, mode, owner_id, scope_id),
        ).fetchone()
        scan_id = int(row[0])
        connection.execute("INSERT INTO scan_jobs (scan_id) VALUES (?)", (scan_id,))
        return scan_id


def compare_scans(first_scan_id: int, second_scan_id: int) -> dict[str, Any]:
    with get_connection() as connection:
        def fingerprints(scan_id: int) -> set[str]:
            return {row[0] for row in connection.execute("SELECT fr.fingerprint FROM finding_records fr JOIN finding_observations fo ON fo.finding_record_id = fr.id WHERE fo.scan_id = ?", (scan_id,))}
        first, second = fingerprints(first_scan_id), fingerprints(second_scan_id)
        return {"new": sorted(second - first), "existing": sorted(first & second), "not_observed": sorted(first - second), "first_scan_id": first_scan_id, "second_scan_id": second_scan_id}


def update_scan(scan_id: int, **values: Any) -> None:
    assignments = ", ".join(f"{key} = ?" for key in values)
    with get_connection() as connection:
        check_lease(connection, scan_id)
        connection.execute(
            f"UPDATE scans SET {assignments} WHERE id = ?", (*values.values(), scan_id)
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
            safe_finding(dict(row))
            for row in connection.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity DESC, port",
                (scan_id,),
            )
        ]
        return result


def list_scans(limit: int = 20, owner_id: int | None = None) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 500))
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


def import_scan(source: str, target: str, findings: list[dict[str, Any]], owner_id: int | None = None) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with get_connection() as connection:
        scan_id = connection.execute(
            """INSERT INTO scans(target, mode, owner_id, status, progress, started_at, completed_at)
               VALUES (?, 'import', ?, 'completed', 100, ?, ?) RETURNING id""",
            (target, owner_id, now, now),
        ).fetchone()[0]
        for finding in findings:
            insert_finding(connection, scan_id, finding)
        _, alerts = write_inventory(connection, scan_id)
        connection.execute(
            "INSERT INTO scan_jobs(scan_id, state, finished_at) VALUES (?, 'completed', ?)",
            (scan_id, now),
        )
    notify_inventory(alerts)
    return scan_id

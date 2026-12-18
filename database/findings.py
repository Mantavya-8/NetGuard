"""SQLite operations for findings."""

from __future__ import annotations

import hashlib
from typing import Any

from redaction import safe_finding
from . import get_connection
from .jobs import check_lease
from ._time import _now


def finding_fingerprint(finding: dict[str, Any]) -> str:
    parts = (
        str(finding.get("host", "")).strip().lower(),
        str(finding.get("port", "")),
        str(finding.get("protocol", "tcp")).strip().lower(),
        str(finding.get("cve_id", "")).strip().upper(),
        str(finding.get("title", "")).strip().lower(),
    )
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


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


def finding_record_access(record_id: int, user_id: int, role: str) -> bool:
    with get_connection() as connection:
        if role == "administrator":
            row = connection.execute("SELECT 1 FROM finding_records WHERE id = ?", (record_id,)).fetchone()
        else:
            row = connection.execute("SELECT 1 FROM finding_records fr JOIN finding_observations fo ON fo.finding_record_id = fr.id JOIN scans s ON s.id = fo.scan_id WHERE fr.id = ? AND s.owner_id = ?", (record_id, user_id)).fetchone()
        return bool(row)


def add_finding(scan_id: int, finding: dict[str, Any]) -> None:
    with get_connection() as connection:
        check_lease(connection, scan_id)
        insert_finding(connection, scan_id, finding)


def insert_finding(connection, scan_id: int, finding: dict[str, Any]) -> None:
    allowed = {"host", "port", "protocol", "service", "product", "version", "cpe", "cve_id",
               "cvss", "confidence", "match_source", "impact", "recommendation", "severity",
               "title", "description", "evidence", "created_at"}
    if not finding.keys() <= allowed:
        raise ValueError("Unexpected finding field")
    finding = safe_finding(finding)
    columns = ["scan_id", *finding]
    connection.execute(
        f"INSERT INTO findings ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
        (scan_id, *finding.values()),
    )

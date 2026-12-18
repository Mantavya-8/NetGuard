"""SQLite operations for schedules."""

from __future__ import annotations

from typing import Any
from datetime import datetime
from scope import normalize_expiry

from . import get_connection
from ._time import _now


def create_schedule(owner_id: int, name: str, target: str, mode: str, frequency: str, next_run_at: str, maintenance_start: str | None = None, maintenance_end: str | None = None) -> int:
    if frequency not in {"once", "daily", "weekly", "monthly"}:
        raise ValueError("Unsupported schedule frequency")
    if mode not in {"quick", "deep"} or not next_run_at:
        raise ValueError("Choose a valid mode and first run time")
    next_run_at = datetime.fromisoformat(normalize_expiry(next_run_at)).isoformat(timespec="seconds")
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

def record_occurrence(schedule: dict, next_run: str | None, scope_id: int | None) -> int | None:
    """Claim the due instant and persist its outcome in one transaction."""
    with get_connection() as con:
        con.execute("BEGIN IMMEDIATE")
        changed = con.execute(
            """UPDATE schedules SET previous_run_at=?, next_run_at=?, enabled=?
               WHERE id=? AND enabled=1 AND next_run_at=?""",
            (_now(), next_run, int(next_run is not None), schedule["id"], schedule["next_run_at"]),
        )
        if not changed.rowcount:
            return None
        scan_id = None
        if scope_id is not None:
            scan_id = con.execute(
                "INSERT INTO scans(target,mode,owner_id,scope_id) VALUES(?,?,?,?) RETURNING id",
                (schedule["target"], schedule["mode"], schedule["owner_id"], scope_id),
            ).fetchone()[0]
            con.execute("INSERT INTO scan_jobs(scan_id) VALUES(?)", (scan_id,))
            con.execute("UPDATE schedules SET last_scan_id=? WHERE id=?", (scan_id, schedule["id"]))
        con.execute(
            "INSERT INTO schedule_executions(schedule_id,scan_id,started_at,status) VALUES(?,?,?,?)",
            (schedule["id"], scan_id, _now(), "queued" if scan_id else "rejected"),
        )
        return scan_id

"""SQLite operations for schedules."""

from __future__ import annotations

from typing import Any

from . import get_connection
from ._time import _now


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

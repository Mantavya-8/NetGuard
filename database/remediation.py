"""SQLite operations for remediation."""

from __future__ import annotations

from typing import Any

from . import get_connection
from ._time import _now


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
        total, completed, overdue = connection.execute("SELECT COUNT(*), SUM(status = 'completed'), SUM(status IN ('open', 'in_progress') AND datetime(due_at) < datetime(?)) FROM remediation_tasks WHERE 1=1" + filter_sql, params).fetchone()
        return {"total": int(total or 0), "completed": int(completed or 0), "overdue": int(overdue or 0), "completion_rate": round((completed or 0) / total * 100, 2) if total else 0.0}

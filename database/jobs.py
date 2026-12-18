"""SQLite operations for jobs."""

from __future__ import annotations

import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from . import get_connection


JOB_STATES = {"queued", "running", "completed", "failed", "cancelled", "partially_completed"}


lease: ContextVar[tuple[int, str, int] | None] = ContextVar("lease", default=None)


def check_lease(connection, scan_id: int) -> None:
    current = lease.get()
    if current is None:
        return
    connection.execute("BEGIN IMMEDIATE")
    row = connection.execute(
        """SELECT 1 FROM scan_jobs WHERE scan_id=? AND id=? AND worker_id=? AND attempts=?
           AND state='running' AND cancel_requested=0""", (scan_id, *current)
    ).fetchone()
    if not row:
        raise RuntimeError("Job cancelled or lease expired")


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
               WHERE state = 'queued' AND cancel_requested = 0 AND attempts < max_attempts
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


def heartbeat_job(job_id: int, worker_id: str | None = None) -> None:
    with get_connection() as connection:
        connection.execute(
            "UPDATE scan_jobs SET heartbeat_at = ? WHERE id = ? AND state = 'running' AND (? IS NULL OR worker_id=?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), job_id, worker_id, worker_id),
        )


def request_job_cancel(scan_id: int) -> bool:
    with get_connection() as connection:
        result = connection.execute(
            "UPDATE scan_jobs SET cancel_requested = 1, finished_at = CASE WHEN state='queued' THEN CURRENT_TIMESTAMP ELSE finished_at END, state=CASE WHEN state='queued' THEN 'cancelled' ELSE state END WHERE scan_id = ? AND state IN ('queued', 'running')",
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
        connection.execute("BEGIN IMMEDIATE")
        job = connection.execute("SELECT * FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
        if not job or job["state"] not in {"queued", "running"}:
            return
        if job["cancel_requested"]:
            state = "cancelled"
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
               WHERE id = ? AND state = 'running' AND cancel_requested=0 AND attempts < max_attempts""",
            (error, job_id),
        )
        if result.rowcount:
            row = connection.execute("SELECT scan_id FROM scan_jobs WHERE id = ?", (job_id,)).fetchone()
            if row:
                connection.execute("UPDATE scans SET status = 'queued', error = ? WHERE id = ?", (error, row["scan_id"]))
        return bool(result.rowcount)


def list_jobs(limit: int = 50, owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT j.*, s.target, s.mode, s.owner_id FROM scan_jobs j JOIN scans s ON s.id = j.scan_id WHERE (? IS NULL OR s.owner_id=?) ORDER BY j.id DESC LIMIT ?",
            (owner_id, owner_id, max(1, min(limit, 200))),
        )]


def recover_stale_jobs(stale_after_seconds: int = 180) -> int:
    cutoff = datetime.now(timezone.utc).timestamp() - stale_after_seconds
    recovered = 0
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("""UPDATE scan_jobs SET state='cancelled',finished_at=CURRENT_TIMESTAMP
                              WHERE state='queued' AND cancel_requested=1""")
        rows = connection.execute("SELECT * FROM scan_jobs WHERE state = 'running'").fetchall()
        for row in rows:
            try:
                heartbeat = datetime.fromisoformat(row["heartbeat_at"]).timestamp()
            except (TypeError, ValueError):
                heartbeat = 0
            if heartbeat >= cutoff:
                continue
            state = "queued"
            if row["cancel_requested"]:
                state = "cancelled"
            elif row["attempts"] >= row["max_attempts"]:
                state = "failed"
            end = None if state == "queued" else datetime.now(timezone.utc).isoformat(timespec="seconds")
            message = "Worker lease expired"
            connection.execute(
                """UPDATE scan_jobs SET state=?, worker_id=NULL, heartbeat_at=NULL,
                   next_attempt_at=NULL, finished_at=?, last_error=? WHERE id=?""",
                (state, end, message, row["id"]),
            )
            connection.execute(
                "UPDATE scans SET status=?, completed_at=?, error=? WHERE id=?",
                (state, end, message if state == "failed" else None, row["scan_id"]),
            )
            recovered += 1
    return recovered

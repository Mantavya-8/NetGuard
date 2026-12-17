from __future__ import annotations

from datetime import datetime, timedelta, timezone

import logging
import sqlite3
import threading

import database
from database.scopes import execution_scopes
from scope import authorize_target


def next_execution(frequency: str, from_time: datetime | None = None) -> str | None:
    if frequency == "once":
        return None
    base = from_time or datetime.now(timezone.utc)
    if frequency == "daily":
        result = base + timedelta(days=1)
    elif frequency == "weekly":
        result = base + timedelta(days=7)
    elif frequency == "monthly":
        result = base + timedelta(days=30)
    else:
        raise ValueError("Unsupported schedule frequency")
    return result.isoformat(timespec="seconds")


def run_due_schedules() -> int:
    executed = 0
    for schedule in database.due_schedules():
        owner_id = int(schedule["owner_id"])
        try:
            scope = authorize_target(schedule["target"], execution_scopes(owner_id))
            scan_id = database.create_scan(schedule["target"], schedule["mode"], owner_id, scope.get("id"))
            database.update_schedule_run(schedule["id"], next_execution(schedule["frequency"]), scan_id, "queued")
            database.audit_event(owner_id, "scheduled_scan_created", "schedule", str(schedule["id"]), "success", f"scan_id={scan_id}")
        except (ValueError, TypeError) as error:
            database.update_schedule_run(schedule["id"], next_execution(schedule["frequency"]), None, "rejected")
            database.audit_event(owner_id, "scheduled_scan_rejected", "schedule", str(schedule["id"]), "denied", str(error))
        executed += 1
    return executed


class ScheduleRunner:
    def __init__(self, interval_seconds: float = 30.0) -> None:
        self.interval_seconds = interval_seconds
        self._stop = False
        self.thread: threading.Thread | None = None

    def stop(self) -> None:
        self._stop = True

    def run(self) -> None:
        import time
        self.thread = threading.current_thread()
        while not self._stop:
            try:
                run_due_schedules()
            except sqlite3.Error as exc:
                logging.warning("Scheduler database operation failed (%s)", type(exc).__name__)
            time.sleep(self.interval_seconds)

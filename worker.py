from __future__ import annotations

import logging
import sqlite3
import threading
import time
import uuid

from database import (
    claim_next_job,
    finish_job,
    get_scan,
    heartbeat_job,
    log_job,
    requeue_job,
    recover_stale_jobs,
    request_job_cancel,
    sync_scan_inventory,
)
from scanner import execute_scan
from database.jobs import get_job, lease, is_job_cancel_requested


class ScanWorker:
    """Small, single-instance-friendly persistent worker for Windows deployments."""

    def __init__(self, *, poll_seconds: float = 1.0, stale_after_seconds: int = 180) -> None:
        self.worker_id = f"netguard-{uuid.uuid4()}"
        self.poll_seconds = poll_seconds
        self.stale_after_seconds = stale_after_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, name="netguard-scan-worker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def run(self) -> None:
        next_recovery = 0.0
        while not self._stop.is_set():
            try:
                if time.monotonic() >= next_recovery:
                    recover_stale_jobs(self.stale_after_seconds)
                    next_recovery = time.monotonic() + min(30, self.stale_after_seconds / 2)
                job = claim_next_job(self.worker_id)
                if job:
                    self._run_job(job)
                    continue
            except sqlite3.Error as exc:
                logging.warning("Worker database operation failed (%s)", type(exc).__name__)
            self._stop.wait(self.poll_seconds)

    def _run_job(self, job: dict[str, object]) -> None:
        job_id = int(job["id"])
        scan_id = int(job["scan_id"])
        log_job(job_id, f"Worker {self.worker_id} claimed scan {scan_id}")
        result: dict[str, object] = {}

        def run_scan() -> None:
            lease.set((job_id, self.worker_id, int(job["attempts"])))
            try:
                scan = get_scan(scan_id)
                if not scan:
                    result["error"] = "Scan record no longer exists"
                    return
                execute_scan(scan_id, str(scan["target"]), str(scan["mode"]), job_id=job_id)
            except Exception as error:  # keep the worker alive if a scanner adapter fails unexpectedly
                result["error"] = f"Job interrupted ({type(error).__name__})"
                logging.error("Job %s failed (%s)", job_id, type(error).__name__)
                log_job(job_id, str(result["error"]), "error")

        task = threading.Thread(target=run_scan, name=f"netguard-job-{job_id}", daemon=True)
        task.start()
        timeout = max(1, int(job.get("timeout_seconds") or 900))
        started = time.monotonic()
        while task.is_alive() and not self._stop.is_set():
            try:
                heartbeat_job(job_id, self.worker_id)
            except sqlite3.Error:
                logging.warning("Heartbeat deferred for job %s", job_id)
            task.join(timeout=1.0)
            if time.monotonic() - started >= timeout:
                result["error"] = f"Scan exceeded {timeout} second timeout"
                break
        current = get_job(job_id)
        if not current or current["worker_id"] != self.worker_id or current["attempts"] != job["attempts"]:
            task.join()
            return
        if task.is_alive():
            try:
                request_job_cancel(scan_id)
            finally:
                task.join()
        scan = get_scan(scan_id)
        if is_job_cancel_requested(job_id):
            finish_job(job_id, "cancelled", str(result.get("error", "Cancelled")))
            return
        if result.get("error"):
            error = str(result["error"])
            if not requeue_job(job_id, error):
                finish_job(job_id, "failed", error)
        elif scan and scan.get("status") == "cancelled":
            finish_job(job_id, "cancelled")
        elif scan and scan.get("status") == "completed":
            sync_scan_inventory(scan_id)
            finish_job(job_id, "completed")
        else:
            error = str(scan.get("error") if scan else "Scan failed")
            if not requeue_job(job_id, error):
                finish_job(job_id, "failed", error)

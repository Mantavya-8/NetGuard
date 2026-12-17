from __future__ import annotations

import json

from datetime import datetime, timezone

import database
import scanner


def test_scan_creation_persists_a_queue_job(test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    job = database.get_job_for_scan(scan_id)
    assert job is not None
    assert job["state"] == "queued"
    assert database.get_scan(scan_id)["status"] == "queued"


def test_claim_is_atomic_and_finishing_updates_scan(test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    first = database.claim_next_job("worker-a")
    second = database.claim_next_job("worker-b")
    assert first is not None and first["scan_id"] == scan_id
    assert second is None
    database.finish_job(int(first["id"]), "completed")
    assert database.get_scan(scan_id)["status"] == "completed"


def test_cancel_request_is_persistent(test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    assert database.request_job_cancel(scan_id)
    job = database.get_job_for_scan(scan_id)
    assert job["cancel_requested"] == 1
    assert database.get_scan(scan_id)["status"] == "cancelled"
    assert not database.claim_next_job("worker-a")


def test_stale_running_job_is_requeued(test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    job = database.claim_next_job("dead-worker")
    assert job is not None
    with database.get_connection() as connection:
        connection.execute("UPDATE scan_jobs SET heartbeat_at = ?, max_attempts = 2 WHERE id = ?", ("2020-01-01T00:00:00+00:00", job["id"]))
    assert database.recover_stale_jobs(1) == 1
    assert database.get_job_for_scan(scan_id)["state"] == "queued"


def test_approved_ports_are_passed_to_scanner(test_app, monkeypatch):
    _app, ids = test_app
    database.update_scope(ids["scope"], ids["admin"], approved_ports=json.dumps([443]))
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    observed = {}

    def fake_nmap(target, deep=True, approved_ports=None):
        observed["ports"] = approved_ports
        return []

    monkeypatch.setattr(scanner, "run_nmap", fake_nmap)
    monkeypatch.setattr(scanner, "run_socket_fallback", lambda *args: [])
    scanner.execute_scan(scan_id, "127.0.0.1", "quick")
    assert observed["ports"] == [443]
    assert database.get_scan(scan_id)["status"] == "completed"

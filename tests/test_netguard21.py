from __future__ import annotations

import json

import app as app_module
import database
from assessment import _assert_safe_destination

from conftest import csrf, login


def test_workspace_views_are_role_aware(client, login_as):
    login_as("viewer", "Viewer-password-123")
    for view in ("assets", "vulnerabilities", "comparison", "risk", "notifications", "remediation"):
        assert client.get(f"/workspace/{view}").status_code == 200
    assert client.get("/workspace/queue").status_code == 403
    assert client.get("/workspace/audit").status_code == 403


def test_retry_creates_a_new_authorized_scan(client, login_as, test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    database.update_scan(scan_id, status="failed", error="controlled test failure")
    login_as()
    response = client.post(f"/api/scans/{scan_id}/retry", headers={"X-CSRF-Token": csrf(client, "/dashboard")})
    assert response.status_code == 201
    replacement = database.get_scan(response.get_json()["scan_id"])
    assert replacement["target"] == "127.0.0.1"
    assert replacement["owner_id"] == ids["admin"]


def test_retry_rejects_running_scan(client, login_as, test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    database.update_scan(scan_id, status="running")
    login_as()
    response = client.post(f"/api/scans/{scan_id}/retry", headers={"X-CSRF-Token": csrf(client, "/dashboard")})
    assert response.status_code == 409


def test_assessment_enforces_scope_port(monkeypatch):
    scope = {"kind": "domain", "value": "example.test", "allow_private": 0, "exclusions": "[]", "approved_ports": json.dumps([443])}
    monkeypatch.setattr("scope.socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr("assessment._resolved_addresses", lambda _hostname: ["93.184.216.34"])
    try:
        _assert_safe_destination("http://example.test:80", [scope])
    except ValueError as error:
        assert "port" in str(error).lower()
    else:
        raise AssertionError("unapproved URL port was accepted")


def test_frontend_exports_are_linked(client, login_as, test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    database.update_scan(scan_id, status="completed")
    login_as()
    page = client.get(f"/results/{scan_id}")
    assert page.status_code == 200
    assert f"/api/scans/{scan_id}/export.csv".encode() in page.data
    assert f"/api/scans/{scan_id}/export.json".encode() in page.data

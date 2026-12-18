from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from conftest import csrf

import database
import scanner


def test_administrator_can_grant_and_revoke_scope_for_analyst(
    client, login_as, test_app
):
    _, ids = test_app
    original_scope = database.get_scope(ids["scope"])

    login_as()
    page = client.get("/scopes").get_data(as_text=True)
    assert "analyst" in page
    response = client.post(
        f"/scopes/{ids['scope']}/grants",
        data={"analyst_id": ids["analyst"], "csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 302
    assert database.get_scope(ids["scope"])["owner_id"] == original_scope["owner_id"]

    client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")})
    login_as("analyst", "Analyst-password-123")
    assert any(
        scope["id"] == ids["scope"]
        for scope in database.scopes_for_user(ids["analyst"])
    )
    response = client.post(
        "/scan",
        data={
            "target": "127.0.0.1",
            "mode": "quick",
            "csrf_token": csrf(client, "/scan"),
        },
    )
    assert response.status_code == 302

    client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")})
    login_as()
    response = client.post(
        f"/scopes/{ids['scope']}/grants/{ids['analyst']}/revoke",
        data={"csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 302

    client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")})
    login_as("analyst", "Analyst-password-123")
    assert all(
        scope["id"] != ids["scope"]
        for scope in database.scopes_for_user(ids["analyst"])
    )
    response = client.post(
        "/scan",
        data={
            "target": "127.0.0.1",
            "mode": "quick",
            "csrf_token": csrf(client, "/scan"),
        },
    )
    assert response.status_code == 400


def test_viewer_cannot_receive_or_use_a_scope_grant(client, login_as, test_app):
    _, ids = test_app
    login_as()
    page = client.get("/scopes").get_data(as_text=True)
    assert 'value="viewer"' not in page
    response = client.post(
        f"/scopes/{ids['scope']}/grants",
        data={"analyst_id": ids["viewer"], "csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 400
    assert database.scopes_for_user(ids["viewer"]) == []

    client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")})
    login_as("viewer", "Viewer-password-123")
    response = client.post(
        f"/scopes/{ids['scope']}/grants",
        data={"analyst_id": ids["viewer"], "csrf_token": csrf(client, "/dashboard")},
    )
    assert response.status_code == 403


def test_revoked_scope_is_rejected_when_queued_scan_executes(
    client, login_as, test_app, monkeypatch
):
    _, ids = test_app
    login_as()
    response = client.post(
        f"/scopes/{ids['scope']}/grants",
        data={"analyst_id": ids["analyst"], "csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 302
    scan_id = database.create_scan("127.0.0.1", "quick", ids["analyst"], ids["scope"])
    response = client.post(
        f"/scopes/{ids['scope']}/grants/{ids['analyst']}/revoke",
        data={"csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 302

    called = []
    monkeypatch.setattr(
        scanner, "run_nmap", lambda *args, **kwargs: called.append(args)
    )
    monkeypatch.setattr(
        scanner, "run_socket_fallback", lambda *args, **kwargs: called.append(args)
    )
    scanner.execute_scan(scan_id, "127.0.0.1", "quick")

    assert called == []
    assert database.get_scan(scan_id)["status"] == "failed"


@pytest.mark.parametrize(
    "policy",
    [
        {"expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat()},
        {"exclusions": '[{"kind":"ip","value":"127.0.0.1"}]'},
    ],
    ids=["expired", "excluded"],
)
def test_granted_scope_expiry_and_exclusions_still_block_execution(
    client, login_as, test_app, monkeypatch, policy
):
    _, ids = test_app
    database.update_scope(ids["scope"], ids["admin"], **policy)
    login_as()
    response = client.post(
        f"/scopes/{ids['scope']}/grants",
        data={"analyst_id": ids["analyst"], "csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 302
    scan_id = database.create_scan("127.0.0.1", "quick", ids["analyst"], ids["scope"])

    called = []
    monkeypatch.setattr(
        scanner, "run_nmap", lambda *args, **kwargs: called.append(args)
    )
    monkeypatch.setattr(
        scanner, "run_socket_fallback", lambda *args, **kwargs: called.append(args)
    )
    scanner.execute_scan(scan_id, "127.0.0.1", "quick")

    assert called == []
    assert database.get_scan(scan_id)["status"] == "failed"


def test_granted_scope_approved_ports_reach_scanner(
    client, login_as, test_app, monkeypatch
):
    _, ids = test_app
    database.update_scope(ids["scope"], ids["admin"], approved_ports="[443]")
    login_as()
    response = client.post(
        f"/scopes/{ids['scope']}/grants",
        data={"analyst_id": ids["analyst"], "csrf_token": csrf(client, "/scopes")},
    )
    assert response.status_code == 302
    scan_id = database.create_scan("127.0.0.1", "quick", ids["analyst"], ids["scope"])

    observed = []
    monkeypatch.setattr(scanner, "run_nmap", lambda *args, **kwargs: [])
    monkeypatch.setattr(
        scanner,
        "run_socket_fallback",
        lambda _target, approved_ports=None, _job_id=None: (
            observed.append(approved_ports) or []
        ),
    )
    scanner.execute_scan(scan_id, "127.0.0.1", "quick")

    assert observed == [[443]]

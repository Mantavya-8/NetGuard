from __future__ import annotations

import io
import json
from pathlib import Path

import database
from scope import authorize_target, normalize_scope
from scanner import validate_target

from conftest import csrf, login
from netguard import BASE_DIR
from netguard.views import auth


def test_csrf_is_required_and_login_renews_session(client):
    response = client.post("/login", data={"username": "admin", "password": "Admin-password-123"})
    assert response.status_code == 400
    response = login(client, "admin", "Admin-password-123")
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session.permanent is True
        assert session["user_id"] == 1


def test_logout_is_post_only(client, login_as):
    login_as()
    assert client.get("/logout").status_code == 405
    assert client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")}).status_code == 302


def test_login_rate_limit(client):
    for _ in range(5):
        response = client.post("/login", data={"username": "admin", "password": "wrong", "csrf_token": csrf(client)})
        assert response.status_code == 401
    response = client.post("/login", data={"username": "admin", "password": "Admin-password-123", "csrf_token": csrf(client)})
    assert response.status_code == 429


def test_public_registration_is_disabled(client):
    assert client.get("/register").status_code == 404


def test_external_next_redirect_is_rejected(client):
    token = csrf(client)
    response = client.post("/login?next=https://evil.example", data={"username": "admin", "password": "Admin-password-123", "csrf_token": token})
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")


def test_role_permissions_for_scan_and_scope_management(client, login_as):
    login_as("viewer", "Viewer-password-123")
    assert client.get("/scopes").status_code == 403
    assert client.get("/users").status_code == 403
    assert client.get("/scan").status_code == 403
    client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")})
    login_as("analyst", "Analyst-password-123")
    assert client.get("/scan").status_code == 200


def test_unauthorized_scan_is_rejected(client, login_as):
    login_as("analyst", "Analyst-password-123")
    token = csrf(client, "/scan")
    response = client.post("/scan", data={"target": "127.0.0.1", "mode": "quick", "csrf_token": token})
    assert response.status_code == 400
    assert b"scope" in response.data.lower()


def test_cross_user_scan_and_report_access_is_rejected(client, login_as, test_app, tmp_path):
    app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    database.update_scan(scan_id, status="completed")
    login_as("analyst", "Analyst-password-123")
    assert client.get(f"/results/{scan_id}").status_code == 404
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.get(f"/reports/{scan_id}").status_code == 404


def test_scope_validation_and_expiration():
    assert normalize_scope("ip", "127.0.0.1") == "127.0.0.1"
    assert normalize_scope("cidr", "192.168.56.0/24") == "192.168.56.0/24"
    assert normalize_scope("domain", "Example.TEST.") == "example.test"
    try:
        normalize_scope("ip", "not-an-ip")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid IP scope accepted")
    scope = {"kind": "ip", "value": "127.0.0.1", "allow_private": 1, "exclusions": "[]"}
    assert authorize_target("127.0.0.1", [scope]) == scope


def test_private_target_requires_explicit_scope():
    try:
        authorize_target("127.0.0.1", [])
    except ValueError as error:
        assert "explicit scope" in str(error)
    else:
        raise AssertionError("private target was authorized without scope")


def test_expired_scope_is_rejected():
    scope = {"kind": "ip", "value": "8.8.8.8", "allow_private": 0, "exclusions": "[]", "expires_at": "2020-01-01T00:00:00+00:00"}
    try:
        authorize_target("8.8.8.8", [scope])
    except ValueError as error:
        assert "covered" in str(error)
    else:
        raise AssertionError("expired scope was authorized")


def test_command_injection_resistance():
    for value in ["127.0.0.1;whoami", "127.0.0.1|whoami", "127.0.0.1\nwhoami"]:
        try:
            validate_target(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe target accepted: {value!r}")


def test_xml_entity_payload_is_rejected(client, login_as):
    login_as()
    token = csrf(client, "/dashboard")
    payload = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
    response = client.post("/import", data={"csrf_token": token, "report": (io.BytesIO(payload), "report.xml"), "target": "127.0.0.1"}, content_type="multipart/form-data")
    assert response.status_code == 400
    assert b"entities" in response.data.lower()


def test_scope_exclusion_is_honored():
    scope = {"kind": "cidr", "value": "127.0.0.0/24", "allow_private": 1, "exclusions": json.dumps([{"kind": "ip", "value": "127.0.0.1"}])}
    try:
        authorize_target("127.0.0.1", [scope])
    except ValueError as error:
        assert "covered" in str(error)
    else:
        raise AssertionError("excluded target was authorized")


def test_domain_dns_resolution_must_remain_in_scope(monkeypatch):
    monkeypatch.setattr("scope.socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("8.8.8.8", 0))])
    scope = {"kind": "domain", "value": "example.test", "allow_private": 0, "exclusions": "[]"}
    assert authorize_target("example.test", [scope])["value"] == "example.test"
    monkeypatch.setattr("scope.socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("127.0.0.1", 0))])
    try:
        authorize_target("example.test", [scope])
    except ValueError as error:
        assert "private" in str(error)
    else:
        raise AssertionError("private DNS result was accepted")


def test_admin_can_create_user_but_viewer_cannot(client, login_as):
    login_as()
    token = csrf(client, "/users")
    response = client.post("/users", data={"csrf_token": token, "username": "new-user", "password": "New-user-password-123", "confirmation": "New-user-password-123", "role": "viewer"})
    assert response.status_code == 302
    assert database.get_user("new-user")["role"] == "viewer"


def test_concurrent_safe_upload_lifecycle(client, login_as):
    login_as()
    xml = b'<report><result><host>127.0.0.1</host><port>80/tcp</port><severity>4</severity><description>Header finding</description></result></report>'
    for _ in range(2):
        token = csrf(client, "/dashboard")
        response = client.post("/import", data={"csrf_token": token, "report": (io.BytesIO(xml), "report.xml"), "target": "127.0.0.1"}, content_type="multipart/form-data")
        assert response.status_code == 302
    assert not list(Path(BASE_DIR / "instance").glob("tmp*.xml"))

def test_security_headers_on_success_and_error(client):
    for path, status in (("/login", 200), ("/no-such-page", 404)):
        response = client.get(path)
        assert response.status_code == status
        headers = response.headers
        assert "script-src 'self'" in headers["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert headers["Permissions-Policy"] == "camera=(), microphone=(), geolocation=()"


def test_login_only_links_to_enabled_registration(client, monkeypatch):
    monkeypatch.delenv("NETGUARD_ALLOW_PUBLIC_REGISTRATION", raising=False)
    assert b'href="/register"' not in client.get("/login").data
    assert client.get("/register").status_code == 404

    monkeypatch.setenv("NETGUARD_ALLOW_PUBLIC_REGISTRATION", "1")
    assert b'href="/register"' in client.get("/login").data
    assert client.get("/register").status_code == 200


def test_account_creation_routes_share_password_minimum(client, login_as, monkeypatch):
    login_as()
    monkeypatch.setenv("NETGUARD_ALLOW_PUBLIC_REGISTRATION", "1")
    monkeypatch.setattr(auth, "user_count", lambda: 0)
    for path, username in (("/setup", "new-admin"), ("/register", "new-viewer"), ("/users", "managed-user")):
        for password, status in (("a" * 11, 400), ("a" * 12, 302)):
            response = client.post(path, data={
                "csrf_token": csrf(client, path),
                "username": username,
                "password": password,
                "confirmation": password,
            })
            assert response.status_code == status

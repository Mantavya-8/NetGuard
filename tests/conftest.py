from __future__ import annotations

import re

import pytest

import app as app_module
import database
import security
from werkzeug.security import generate_password_hash


@pytest.fixture()
def test_app(tmp_path, monkeypatch):
    database.DB_PATH = tmp_path / "scanner.db"
    database.init_db()
    admin_id = database.create_user_with_role("admin", generate_password_hash("Admin-password-123"), "administrator")
    analyst_id = database.create_user_with_role("analyst", generate_password_hash("Analyst-password-123"), "security_analyst")
    viewer_id = database.create_user_with_role("viewer", generate_password_hash("Viewer-password-123"), "viewer")
    scope_id = database.create_scope(admin_id, kind="ip", value="127.0.0.1", allow_private=True)
    app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
    security._login_failures.clear()
    monkeypatch.setattr(app_module.executor, "submit", lambda *args, **kwargs: None)
    yield app_module.app, {"admin": admin_id, "analyst": analyst_id, "viewer": viewer_id, "scope": scope_id}


@pytest.fixture()
def client(test_app):
    app, _ids = test_app
    return app.test_client()


def csrf(client, path="/login"):
    response = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, response.data[:500]
    return match.group(1).decode()


def login(client, username, password):
    token = csrf(client)
    return client.post("/login", data={"username": username, "password": password, "csrf_token": token})


@pytest.fixture()
def login_as(client):
    def _login(username="admin", password="Admin-password-123"):
        response = login(client, username, password)
        assert response.status_code == 302
        return response

    return _login

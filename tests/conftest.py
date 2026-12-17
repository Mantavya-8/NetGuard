from __future__ import annotations

import re
import secrets
import socket
import subprocess
from functools import lru_cache

import pytest

import database
from werkzeug.security import generate_password_hash

from netguard import create_app


@pytest.fixture(autouse=True)
def isolate_external_operations(monkeypatch, tmp_path):
    def deny(*args, **kwargs):
        raise AssertionError("External operation requires an explicit test double")

    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket.socket, "sendto", deny)
    monkeypatch.setattr(subprocess, "Popen", deny)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "scanner.db")
    monkeypatch.setenv("NETGUARD_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("NETGUARD_ENV", "testing")
    monkeypatch.setenv("NETGUARD_ENABLE_EMAIL", "0")
    monkeypatch.setenv("NETGUARD_ALLOW_PUBLIC_REGISTRATION", "0")
    monkeypatch.setattr("netguard.config._load_local_env", lambda path: None)


@lru_cache(maxsize=3)
def fixture_hash(value):
    return generate_password_hash(value)


@pytest.fixture()
def test_app(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "scanner.db")
    app = create_app({"TESTING": True})
    admin_id = database.create_user_with_role("admin", fixture_hash("Admin-password-123"), "administrator")
    analyst_id = database.create_user_with_role("analyst", fixture_hash("Analyst-password-123"), "security_analyst")
    viewer_id = database.create_user_with_role("viewer", fixture_hash("Viewer-password-123"), "viewer")
    scope_id = database.create_scope(admin_id, kind="ip", value="127.0.0.1", allow_private=True)
    return app, {"admin": admin_id, "analyst": analyst_id, "viewer": viewer_id, "scope": scope_id}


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

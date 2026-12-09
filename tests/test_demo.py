from contextlib import closing
import sqlite3

import pytest

import database
from conftest import csrf, login
from demo_app import create_demo_app
from seed_demo import ASSETS, DEMO_PASSWORD, seed_demo


def test_demo_data_is_repeatable_and_http_requests_are_read_only(tmp_path, monkeypatch):
    path = tmp_path / "demo.db"
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "normal.db")
    assert seed_demo(path) is True
    assert seed_demo(path) is False
    app = create_demo_app(path)
    app.testing = True

    with app.test_client() as viewer:
        assert login(viewer, "demo-viewer", DEMO_PASSWORD).status_code == 302
        dashboard = viewer.get("/dashboard")
        assert dashboard.status_code == 200
        assert b"192.0.2.10" in dashboard.data
        assert len(viewer.get("/api/assets").json) == len(ASSETS)
        assert len(viewer.get("/api/risk").json) == len(ASSETS) * 4

    with app.test_client() as admin:
        assert login(admin, "demo-admin", DEMO_PASSWORD).status_code == 302
        token = csrf(admin, "/users")
        assert admin.post("/scan", data={"target": "192.0.2.10", "csrf_token": token}).status_code == 403
        assert admin.post("/users", data={"username": "new-account", "csrf_token": token}).status_code == 403
        assert admin.post("/logout", data={"csrf_token": token}).status_code == 302

    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == len(ASSETS) * 4
        assert not connection.execute("SELECT 1 FROM scan_jobs WHERE state != 'completed'").fetchone()
        assert not connection.execute("PRAGMA foreign_key_check").fetchone()
    assert not (tmp_path / "normal.db").exists()


def test_seed_refuses_an_existing_non_demo_database(tmp_path):
    path = tmp_path / "existing.db"
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("CREATE TABLE existing (value TEXT)")
    with pytest.raises(ValueError, match="requires a new SQLite database"):
        seed_demo(path)
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master").fetchall() == [("existing",)]

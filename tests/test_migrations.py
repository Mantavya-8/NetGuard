import sqlite3
from contextlib import closing

import pytest

import database
import migrations


def test_upgrade_preserves_legacy_data_and_ignores_prefilled_versions(tmp_path, monkeypatch):
    original = tmp_path / "legacy.db"
    upgraded = tmp_path / "upgraded.db"
    with closing(sqlite3.connect(original)) as source, closing(sqlite3.connect(upgraded)) as copy:
        source.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
            CREATE TABLE scans (id INTEGER PRIMARY KEY, target TEXT, status TEXT);
            CREATE TABLE findings (id INTEGER PRIMARY KEY, scan_id INTEGER, title TEXT);
            CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
            INSERT INTO users VALUES (7, 'legacy-user', 'legacy-hash');
            INSERT INTO scans VALUES (12, '192.0.2.12', 'completed');
            INSERT INTO findings VALUES (15, 12, 'Historical finding');
            INSERT INTO schema_version VALUES (2), (3), (4), (5), (6), (7), (8), (9), (10);
        """)
        source.backup(copy)

    monkeypatch.setattr(database, "DB_PATH", upgraded)
    database.init_db()
    database.init_db()

    with closing(database.get_connection()) as connection:
        assert tuple(connection.execute("SELECT username, password_hash, role FROM users").fetchone()) == (
            "legacy-user", "legacy-hash", "viewer",
        )
        assert tuple(connection.execute("SELECT id, target, status, mode, progress FROM scans").fetchone()) == (
            12, "192.0.2.12", "completed", "quick", 0,
        )
        assert tuple(connection.execute("SELECT id, scan_id, title, cvss FROM findings").fetchone()) == (
            15, 12, "Historical finding", None,
        )
        assert connection.execute("SELECT COUNT(*) FROM scan_jobs").fetchone()[0] == 0
        assert "owner_id" in {row["name"] for row in connection.execute("PRAGMA table_info(assets)")}
        assert [row[0] for row in connection.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        )] == list(range(1, 13))
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []


def test_failed_upgrade_rolls_back_schema_and_can_be_retried(tmp_path, monkeypatch):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    monkeypatch.setattr(migrations, "MIGRATIONS_DIR", scripts)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "scanner.db")
    (scripts / "001_baseline.sql").write_text("CREATE TABLE baseline (id INTEGER);\n")
    database.init_db()

    second = scripts / "002_example.sql"
    second.write_text("CREATE TABLE second (id INTEGER);\nINSERT INTO missing VALUES (1);\n")
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        database.init_db()

    with closing(database.get_connection()) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert tables == {"baseline", "schema_migrations"}
        assert [row[0] for row in connection.execute("SELECT version FROM schema_migrations")] == [1]

    second.write_text("CREATE TABLE second (id INTEGER);\n")
    database.init_db()
    with closing(database.get_connection()) as connection:
        assert connection.execute("SELECT COUNT(*) FROM second").fetchone()[0] == 0
        assert [row[0] for row in connection.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        )] == [1, 2]

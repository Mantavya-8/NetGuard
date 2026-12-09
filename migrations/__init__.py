"""Apply NetGuard schema migrations under a SQLite write lock."""

import re
import sqlite3
from importlib import import_module
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent
MIGRATION_NAME = re.compile(r"(\d{3,})_[a-z][a-z_0-9]*\.(sql|py)")


def _execute_sql(connection: sqlite3.Connection, path: Path) -> None:
    # executescript() commits an open transaction before running its input.
    statement = ""
    for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            connection.execute(statement)
            statement = ""
    if statement.strip():
        raise ValueError(f"Unterminated statement in {path.name}")


def apply_migrations(connection: sqlite3.Connection) -> None:
    migrations = sorted(
        (int(match[1]), path)
        for path in MIGRATIONS_DIR.iterdir()
        if (match := MIGRATION_NAME.fullmatch(path.name))
    )
    versions = [version for version, _ in migrations]
    if not versions or versions != list(range(1, len(versions) + 1)):
        raise RuntimeError("NetGuard migrations must have unique, consecutive versions")

    # Older releases prefilled schema_version. Replay the additive migrations
    # once and track verified applications separately.
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, "
            "applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        applied = {row[0] for row in connection.execute("SELECT version FROM schema_migrations")}
        if applied.difference(versions):
            raise RuntimeError("This database requires a newer version of NetGuard")

        for version, path in migrations:
            if version in applied:
                continue
            if path.suffix == ".sql":
                _execute_sql(connection, path)
            else:
                import_module(f".{path.stem}", __package__).apply(connection)
            connection.execute(
                "INSERT INTO schema_migrations (version) VALUES (?)", (version,)
            )

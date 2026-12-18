"""SQLite operations for users."""

from __future__ import annotations

from typing import Any

from . import get_connection


def user_count() -> int:
    with get_connection() as connection:
        return int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])


def create_user(username: str, password_hash: str) -> None:
    with get_connection() as connection:
        connection.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )


def create_user_with_role(username: str, password_hash: str, role: str = "viewer") -> int:
    if role not in {"administrator", "security_analyst", "viewer"}:
        raise ValueError("Invalid role")
    with get_connection() as connection:
        row = connection.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?) RETURNING id",
            (username, password_hash, role),
        ).fetchone()
        return int(row[0])


def get_user(username: str) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [dict(row) for row in connection.execute("SELECT id, username, role, created_at FROM users ORDER BY id")]


def update_user_role(user_id: int, role: str) -> None:
    if role not in {"administrator", "security_analyst", "viewer"}:
        raise ValueError("Invalid role")
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if role != "administrator" and not connection.execute(
            "SELECT 1 FROM users WHERE role='administrator' AND id<>?", (user_id,)
        ).fetchone():
            raise ValueError("Keep at least one administrator")
        connection.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def bootstrap_admin(username: str, password_hash: str) -> bool:
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return False
        connection.execute(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,'administrator')",
            (username, password_hash),
        )
        return True

def register_viewer(username: str, password_hash: str) -> bool:
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if not connection.execute("SELECT 1 FROM users WHERE role='administrator'").fetchone():
            return False
        connection.execute(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,'viewer')",
            (username, password_hash),
        )
        return True

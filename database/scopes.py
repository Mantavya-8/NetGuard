"""SQLite operations for scopes."""

from __future__ import annotations

import json
from typing import Any

from . import get_connection


def create_scope(owner_id: int, *, kind: str, value: str, include_subdomains: bool = False,
                allow_private: bool = False, exclusions: list[dict[str, str]] | None = None,
                approved_ports: list[int] | None = None, expires_at: str | None = None,
                max_targets: int = 1, rate_limit: float = 1.0, concurrency_limit: int = 1,
                notes: str = "") -> int:
    with get_connection() as connection:
        row = connection.execute(
            """INSERT INTO authorized_scopes
            (owner_id, kind, value, include_subdomains, allow_private, exclusions,
             approved_ports, expires_at, max_targets, rate_limit, concurrency_limit, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id""",
            (owner_id, kind, value, int(include_subdomains), int(allow_private),
             json.dumps(exclusions or []), json.dumps(approved_ports) if approved_ports else None,
             expires_at, max_targets, rate_limit, concurrency_limit, notes),
        ).fetchone()
        return int(row[0])


def list_scopes(owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        if owner_id is None:
            rows = connection.execute(
                """SELECT authorized_scopes.*, users.role AS owner_role
                   FROM authorized_scopes JOIN users ON users.id = authorized_scopes.owner_id
                   ORDER BY authorized_scopes.id DESC"""
            )
        else:
            rows = connection.execute(
                """SELECT DISTINCT authorized_scopes.*, owners.role AS owner_role
                   FROM authorized_scopes JOIN users owners ON owners.id = authorized_scopes.owner_id
                   LEFT JOIN scope_grants ON scope_grants.scope_id = authorized_scopes.id
                   WHERE authorized_scopes.owner_id = ? OR scope_grants.analyst_id = ?
                   ORDER BY authorized_scopes.id DESC""",
                (owner_id, owner_id),
            )
        return [dict(row) for row in rows]


def get_scope(scope_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM authorized_scopes WHERE id = ?", (scope_id,)).fetchone()
        return dict(row) if row else None


def update_scope(scope_id: int, owner_id: int, **values: Any) -> None:
    allowed = {"expires_at", "notes", "exclusions", "approved_ports", "max_targets", "rate_limit", "concurrency_limit"}
    if not values or any(key not in allowed for key in values):
        raise ValueError("Invalid scope update")
    assignments = ", ".join(f"{key} = ?" for key in values)
    with get_connection() as connection:
        connection.execute(f"UPDATE authorized_scopes SET {assignments} WHERE id = ? AND owner_id = ?", (*values.values(), scope_id, owner_id))


def scopes_for_user(user_id: int) -> list[dict[str, Any]]:
    return list_scopes(user_id)


def list_scope_grants() -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [
            dict(row)
            for row in connection.execute(
                """SELECT sg.scope_id, sg.analyst_id, sg.granted_by, sg.granted_at,
                          u.username AS analyst_username
                   FROM scope_grants sg JOIN users u ON u.id = sg.analyst_id
                   ORDER BY sg.scope_id, u.username COLLATE NOCASE"""
            )
        ]


def grant_scope(scope_id: int, analyst_id: int, granted_by: int) -> None:
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        analyst = connection.execute(
            "SELECT role FROM users WHERE id = ?", (analyst_id,)
        ).fetchone()
        if analyst is None or analyst["role"] != "security_analyst":
            raise ValueError("Choose an active security analyst.")
        administrator = connection.execute(
            "SELECT role FROM users WHERE id = ?", (granted_by,)
        ).fetchone()
        if administrator is None or administrator["role"] != "administrator":
            raise ValueError("Only an administrator can grant scope access.")
        scope = connection.execute(
            """SELECT 1 FROM authorized_scopes s JOIN users u ON u.id = s.owner_id
               WHERE s.id = ? AND u.role = 'administrator'""",
            (scope_id,),
        ).fetchone()
        if scope is None:
            raise ValueError("Only an administrator-owned scope can be granted.")
        connection.execute(
            "INSERT OR IGNORE INTO scope_grants(scope_id, analyst_id, granted_by) VALUES (?, ?, ?)",
            (scope_id, analyst_id, granted_by),
        )


def revoke_scope_grant(scope_id: int, analyst_id: int) -> bool:
    with get_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM scope_grants WHERE scope_id = ? AND analyst_id = ?",
            (scope_id, analyst_id),
        )
        return cursor.rowcount > 0


def execution_scopes(user_id: int) -> list[dict[str, Any]]:
    from .users import get_user_by_id

    user = get_user_by_id(user_id)
    if not user or user["role"] not in {"administrator", "security_analyst"}:
        raise ValueError("Account is no longer authorized for assessment")
    return list_scopes(None if user["role"] == "administrator" else user_id)

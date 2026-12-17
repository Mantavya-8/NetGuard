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
            rows = connection.execute("SELECT * FROM authorized_scopes ORDER BY id DESC")
        else:
            rows = connection.execute("SELECT * FROM authorized_scopes WHERE owner_id = ? ORDER BY id DESC", (owner_id,))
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

def execution_scopes(user_id: int) -> list[dict[str, Any]]:
    from .users import get_user_by_id

    user = get_user_by_id(user_id)
    if not user or user["role"] not in {"administrator", "security_analyst"}:
        raise ValueError("Account is no longer authorized for assessment")
    return list_scopes(None if user["role"] == "administrator" else user_id)

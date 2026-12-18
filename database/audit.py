"""SQLite operations for audit."""

from __future__ import annotations

from typing import Any

from redaction import origin, redact
from . import get_connection


def audit_event(user_id: int | None, action: str, resource_type: str | None, resource_id: str | None, outcome: str, details: str = "") -> None:
    if resource_type == "url":
        resource_id = origin(resource_id or "")
    details = redact(details)
    with get_connection() as connection:
        connection.execute("INSERT INTO audit_events (user_id, action, resource_type, resource_id, outcome, details) VALUES (?, ?, ?, ?, ?, ?)", (user_id, action, resource_type, resource_id, outcome, details[:4000]))


def list_audit_events(limit: int = 100) -> list[dict[str, Any]]:
    with get_connection() as connection:
        return [dict(row) for row in connection.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),))]

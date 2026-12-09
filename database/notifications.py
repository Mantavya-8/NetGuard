"""SQLite operations for notifications."""

from __future__ import annotations

from typing import Any

from . import get_connection


def create_notification(user_id: int | None, kind: str, title: str, message: str, resource_type: str | None = None, resource_id: str | None = None) -> int:
    with get_connection() as connection:
        row = connection.execute("INSERT INTO notifications (user_id, kind, title, message, resource_type, resource_id) VALUES (?, ?, ?, ?, ?, ?) RETURNING id", (user_id, kind, title, message, resource_type, resource_id)).fetchone()
        notification_id = int(row[0])
    from notifications import send_email_notification
    send_email_notification(title, message)
    return notification_id


def list_notifications(user_id: int, unread_only: bool = False) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT * FROM notifications WHERE user_id IS NULL OR user_id = ?"
        params: list[Any] = [user_id]
        if unread_only:
            query += " AND read_at IS NULL"
        query += " ORDER BY created_at DESC LIMIT 100"
        return [dict(row) for row in connection.execute(query, params)]

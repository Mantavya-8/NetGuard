"""SQLite operations for assets."""

from __future__ import annotations

import sqlite3
import hashlib
import ipaddress
from typing import Any

from . import get_connection
from ._time import _now


def _asset_identity(host: str, target: str) -> tuple[str, str]:
    value = (host or target or "unknown").strip().lower().rstrip(".")
    try:
        value = ipaddress.ip_address(value).compressed
        return f"ip:{value}", value
    except ValueError:
        return f"host:{value}", value


def _get_or_create_asset(connection: sqlite3.Connection, host: str, target: str, observed_at: str, owner_id: int | None = None) -> dict[str, Any]:
    identity_key, display_name = _asset_identity(host, target)
    canonical = identity_key
    identity_key = f"{owner_id}:{canonical}"
    row = connection.execute(
        "SELECT * FROM assets WHERE identity_key IN (?, ?) AND owner_id IS ?",
        (identity_key, canonical, owner_id),
    ).fetchone()
    if row:
        connection.execute("UPDATE assets SET last_seen = ?, owner_id = COALESCE(owner_id, ?), updated_at = ? WHERE id = ?", (observed_at, owner_id, observed_at, row["id"]))
        return dict(connection.execute("SELECT * FROM assets WHERE id = ?", (row["id"],)).fetchone())
    uid = hashlib.sha256(identity_key.encode("utf-8")).hexdigest()[:32]
    connection.execute(
        """INSERT INTO assets (asset_uid, identity_key, display_name, hostname, primary_ip, owner_id, first_seen, last_seen)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (uid, identity_key, display_name, display_name if not display_name.replace(".", "").isdigit() else None,
         display_name if canonical.startswith("ip:") else None, owner_id, observed_at, observed_at),
    )
    asset_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
    connection.execute("INSERT OR IGNORE INTO asset_identifiers (asset_id, kind, value) VALUES (?, ?, ?)", (asset_id, f"host:{owner_id}", display_name))
    return dict(connection.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone())


def update_asset(asset_id: int, **values: Any) -> None:
    allowed = {"display_name", "hostname", "domain_name", "mac_address", "os_name", "os_confidence", "owner", "department", "asset_group", "tags", "criticality", "internet_exposed", "risk_level"}
    if not values or any(key not in allowed for key in values):
        raise ValueError("Invalid asset update")
    assignments = ", ".join(f"{key} = ?" for key in values)
    with get_connection() as connection:
        connection.execute(f"UPDATE assets SET {assignments}, updated_at = ? WHERE id = ?", (*values.values(), _now(), asset_id))


def list_assets(limit: int = 100, search: str = "", owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT * FROM assets"
        params: list[Any] = []
        filters: list[str] = []
        if owner_id is not None:
            filters.append("owner_id = ?")
            params.append(owner_id)
        if search.strip():
            filters.append("(display_name LIKE ? OR hostname LIKE ? OR primary_ip LIKE ?)")
            term = f"%{search.strip()}%"
            params.extend([term, term, term])
        if filters:
            query += " WHERE " + " AND ".join(filters)
        query += " ORDER BY risk_level DESC, criticality DESC, display_name LIMIT ?"
        params.append(max(1, min(limit, 500)))
        return [dict(row) for row in connection.execute(query, params)]

def asset_access(asset_id: int, owner_id: int | None) -> bool:
    with get_connection() as connection:
        return connection.execute(
            "SELECT 1 FROM assets WHERE id=? AND (? IS NULL OR owner_id=?)",
            (asset_id, owner_id, owner_id),
        ).fetchone() is not None

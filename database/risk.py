"""SQLite operations for risk."""

from __future__ import annotations

from typing import Any

from . import get_connection


def list_risk_assessments(limit: int = 100, owner_id: int | None = None) -> list[dict[str, Any]]:
    with get_connection() as connection:
        query = "SELECT ra.*, fr.title, fr.cve_id FROM risk_assessments ra LEFT JOIN finding_records fr ON fr.id = ra.finding_record_id"
        params: tuple[Any, ...] = ()
        if owner_id is not None:
            query += " WHERE EXISTS (SELECT 1 FROM finding_observations fo JOIN scans s ON s.id = fo.scan_id WHERE fo.finding_record_id = ra.finding_record_id AND s.owner_id = ?)"
            params = (owner_id,)
        query += " ORDER BY ra.created_at DESC LIMIT ?"
        return [dict(row) for row in connection.execute(query, (*params, max(1, min(limit, 500))))]

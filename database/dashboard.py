"""Owner-filtered data for the dashboard charts and activity panels."""

from __future__ import annotations

import json
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

from . import get_connection
from .remediation import remediation_metrics
from .scans import dashboard_metrics, dashboard_stats


def dashboard_snapshot(owner_id: int | None) -> dict[str, Any]:
    today = datetime.now(timezone.utc).date()
    recent = (today - timedelta(days=29)).isoformat()
    prior = (today - timedelta(days=59)).isoformat()
    owner = (owner_id, owner_id)
    with closing(get_connection()) as db:
        periods = db.execute(
            """WITH ranked AS (
                SELECT ra.score, date(ra.created_at) >= ? AS recent,
                       ROW_NUMBER() OVER (
                           PARTITION BY COALESCE(ra.finding_record_id, -ra.id), date(ra.created_at) >= ?
                           ORDER BY julianday(ra.created_at) DESC, ra.id DESC
                       ) AS rank
                FROM risk_assessments ra
                LEFT JOIN findings f ON f.id = ra.finding_id
                LEFT JOIN scans s ON s.id = f.scan_id
                WHERE date(ra.created_at) >= ? AND (? IS NULL OR s.owner_id = ?)
            )
            SELECT recent, ROUND(AVG(score), 1) FROM ranked WHERE rank = 1 GROUP BY recent""",
            (recent, recent, prior, *owner),
        ).fetchall()
        posture = dict(periods)
        scan_counts = db.execute(
            """SELECT COUNT(*), SUM(date(created_at) >= ?),
                      SUM(date(created_at) >= ? AND date(created_at) < ?)
               FROM scans WHERE (? IS NULL OR owner_id = ?)""",
            (recent, prior, recent, *owner),
        ).fetchone()
        new_assets, new_high_risk_assets = db.execute(
            """SELECT COUNT(*), SUM(risk_level IN ('high', 'critical'))
               FROM assets WHERE date(first_seen) >= ? AND (? IS NULL OR owner_id = ?)""",
            (recent, *owner),
        ).fetchone()
        new_open_findings = db.execute(
            """SELECT COUNT(*) FROM (
                SELECT fr.id
                FROM finding_records fr JOIN finding_observations fo ON fo.finding_record_id = fr.id
                JOIN scans s ON s.id = fo.scan_id
                WHERE fr.current_status IN ('open', 'in_progress', 'pending_verification', 'reopened')
                  AND (? IS NULL OR s.owner_id = ?)
                GROUP BY fr.id HAVING MIN(date(fo.observed_at)) >= ?
            )""",
            (*owner, recent),
        ).fetchone()[0]
        findings_by_day = dict(db.execute(
            """SELECT date(s.created_at), COUNT(f.id) FROM scans s
               JOIN findings f ON f.scan_id = s.id
               WHERE date(s.created_at) >= ? AND (? IS NULL OR s.owner_id = ?)
               GROUP BY date(s.created_at)""",
            (prior, *owner),
        ))
        assets = db.execute(
            """WITH host_scores AS (
                SELECT COALESCE(f.host, s.target) AS host, MAX(ra.score) AS score
                FROM risk_assessments ra JOIN findings f ON f.id = ra.finding_id
                JOIN scans s ON s.id = f.scan_id
                WHERE date(ra.created_at) >= ? AND (? IS NULL OR s.owner_id = ?)
                GROUP BY COALESCE(f.host, s.target)
            )
            SELECT a.display_name AS name, h.score, a.risk_level AS severity
            FROM assets a JOIN host_scores h ON h.host = COALESCE(a.primary_ip, a.hostname, a.display_name)
            WHERE (? IS NULL OR a.owner_id = ?)
            ORDER BY h.score DESC, a.display_name LIMIT 10""",
            (recent, *owner, *owner),
        ).fetchall()
        priorities = db.execute(
            """WITH ranked AS (
                SELECT fr.title, fr.cve_id, ra.score, ra.severity, ra.breakdown, f.scan_id,
                       ROW_NUMBER() OVER (
                           PARTITION BY fr.id ORDER BY julianday(ra.created_at) DESC, ra.id DESC
                       ) AS rank
                FROM risk_assessments ra JOIN finding_records fr ON fr.id = ra.finding_record_id
                LEFT JOIN findings f ON f.id = ra.finding_id
                LEFT JOIN scans s ON s.id = f.scan_id
                WHERE fr.current_status IN ('open', 'in_progress', 'pending_verification', 'reopened')
                  AND (? IS NULL OR s.owner_id = ?)
            )
            SELECT * FROM ranked WHERE rank = 1 ORDER BY score DESC, title LIMIT 5""",
            owner,
        ).fetchall()
        activity = db.execute(
            """SELECT action, outcome, created_at FROM audit_events
               WHERE (? IS NULL OR user_id = ?) ORDER BY id DESC LIMIT 5""",
            owner,
        ).fetchall()
        jobs = dict(db.execute(
            """SELECT j.state, COUNT(*) FROM scan_jobs j JOIN scans s ON s.id = j.scan_id
               WHERE (? IS NULL OR s.owner_id = ?) GROUP BY j.state""",
            owner,
        ))

    trend = []
    for offset in range(56, 0, -7):
        start = today - timedelta(days=offset - 1)
        total = sum(findings_by_day.get((start + timedelta(days=day)).isoformat(), 0) for day in range(7))
        trend.append({"date": start.isoformat(), "total": total})

    metrics = dashboard_metrics(owner_id)
    current, previous = posture.get(1), posture.get(0)
    return {
        "score": current,
        "score_delta": round(current - previous, 1) if current is not None and previous is not None else None,
        "kpis": [
            {"label": "Total scans", "value": scan_counts[0], "delta": (scan_counts[1] or 0) - (scan_counts[2] or 0)},
            {"label": "Tracked assets", "value": metrics["assets"], "new": new_assets},
            {"label": "Open findings", "value": metrics["open_vulnerabilities"], "new": new_open_findings},
            {"label": "High-risk assets", "value": metrics["high_risk_assets"], "new": new_high_risk_assets or 0},
        ],
        "severity": dashboard_stats(owner_id)["severity"],
        "trend": trend,
        "assets": [dict(row) for row in assets],
        "priorities": [_priority(row) for row in priorities],
        "activity": [dict(row) for row in activity],
        "queue": {state: jobs.get(state, 0) for state in ("queued", "running", "completed", "failed")},
        "remediation": remediation_metrics(owner_id),
    }


def _priority(row: Any) -> dict[str, Any]:
    finding = dict(row)
    try:
        breakdown = json.loads(finding.pop("breakdown"))
    except (ValueError, TypeError):
        breakdown = {}
    if not isinstance(breakdown, dict):
        breakdown = {}
    finding["cvss"] = _normalized_score(breakdown, "cvss", 10)
    finding["epss"] = _normalized_score(breakdown, "epss", 100)
    finding["kev"] = _normalized_score(breakdown, "kev", 1) == 1
    return finding


def _normalized_score(breakdown: dict, factor: str, scale: int) -> float | None:
    details = breakdown.get(factor)
    value = details.get("normalized") if isinstance(details, dict) else None
    return round(value * scale, 2) if isinstance(value, (int, float)) else None


def recent_scans(owner_id: int | None, limit: int = 10) -> list[dict[str, Any]]:
    with closing(get_connection()) as db:
        rows = db.execute(
            """SELECT s.*, COUNT(f.id) AS finding_count FROM scans s
               LEFT JOIN findings f ON f.scan_id = s.id
               WHERE (? IS NULL OR s.owner_id = ?)
               GROUP BY s.id ORDER BY julianday(s.created_at) DESC, s.id DESC LIMIT ?""",
            (owner_id, owner_id, limit),
        )
        return [dict(row) for row in rows]

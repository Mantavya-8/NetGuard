"""SQLite operations for inventory."""

from __future__ import annotations

from contextlib import nullcontext

from redaction import safe_finding
from . import get_connection
from ._time import _now
from .assets import _get_or_create_asset
from .findings import finding_fingerprint
from .notifications import create_notification


def sync_scan_inventory(scan_id: int) -> int:
    """Persist assets, services, findings, and redacted detection evidence for a scan."""
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        created, alerts = write_inventory(connection, scan_id)
    notify_inventory(alerts)
    return created


def write_inventory(transaction, scan_id: int) -> tuple[int, list[tuple]]:
    from risk import RiskInputs, persist_risk_assessment

    observed_at = _now()
    created = 0
    risk_inputs: list[tuple[int, int, RiskInputs]] = []
    alerts = []
    with nullcontext(transaction) as connection:
        scan = connection.execute("SELECT target, owner_id, created_at FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return 0, []
        target = str(scan["target"])
        rows = connection.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        touched = set()
        for row in rows:
            finding = safe_finding(dict(row))
            asset = _get_or_create_asset(connection, str(finding.get("host") or target), target, observed_at, scan["owner_id"])
            finding["host"] = finding.get("host") or target
            touched.add(asset["id"])
            if finding.get("port"):
                connection.execute(
                    """INSERT OR IGNORE INTO asset_services
                       (asset_id, scan_id, host, port, protocol, service, product, version, cpe, observed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (asset["id"], scan_id, finding.get("host"), finding.get("port"), finding.get("protocol"), finding.get("service"), finding.get("product"), finding.get("version"), finding.get("cpe"), observed_at),
                )
            fingerprint = f"{scan['owner_id']}:{finding_fingerprint(finding)}"
            record = connection.execute("SELECT * FROM finding_records WHERE fingerprint = ?", (fingerprint,)).fetchone()
            if not record:
                connection.execute("INSERT INTO finding_records (fingerprint, owner_id, title, cve_id) VALUES (?, ?, ?, ?)", (fingerprint, scan["owner_id"], finding.get("title", "Finding"), finding.get("cve_id") or None))
                record = connection.execute("SELECT * FROM finding_records WHERE fingerprint = ?", (fingerprint,)).fetchone()
                created += 1
            connection.execute(
                "INSERT OR IGNORE INTO asset_findings(asset_id, finding_record_id) VALUES (?,?)",
                (asset["id"], record["id"]),
            )
            observation = connection.execute(
                "INSERT OR IGNORE INTO finding_observations (finding_record_id, finding_id, scan_id, observed_at, reliable) VALUES (?, ?, ?, ?, ?)",
                (record["id"], finding["id"], scan_id, observed_at, int(finding.get("confidence") in {"confirmed", "high"})),
            )
            if observation.rowcount:
                connection.execute(
                    "INSERT OR IGNORE INTO detection_evidence (finding_id, detection_method, affected_endpoint, supporting_evidence, detected_at, detection_confidence, scanner_rule_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (finding["id"], finding.get("match_source") or "scanner observation", f"{finding.get('host', target)}:{finding.get('port', '')}", str(finding.get("evidence") or "")[:4000], observed_at, finding.get("confidence") or "informational", finding.get("match_source")),
                )
                if (
                    record["current_status"] == "fixed"
                    and finding.get("confidence") in {"confirmed", "high"}
                    and connection.execute(
                        "SELECT julianday(?) > julianday(?)",
                        (scan["created_at"], record["updated_at"]),
                    ).fetchone()[0]
                ):
                    connection.execute("UPDATE finding_records SET current_status = 'reopened', updated_at = ? WHERE id = ?", (observed_at, record["id"]))
                    connection.execute("INSERT INTO finding_status_history (finding_record_id, old_status, new_status, note) VALUES (?, ?, 'reopened', ?)", (record["id"], "fixed", "Reliable recurrence observed in a later scan"))
                try:
                    epss_score = kev_present = None
                    if finding.get("cve_id"):
                        epss_row = connection.execute("SELECT score FROM epss_intelligence WHERE cve_id = ? AND julianday('now')-julianday(fetched_at) BETWEEN 0 AND 7", (str(finding["cve_id"]).upper(),)).fetchone()
                        kev_row = connection.execute("SELECT 1 FROM kev_intelligence WHERE cve_id = ? AND julianday('now')-julianday(fetched_at) BETWEEN 0 AND 7", (str(finding["cve_id"]).upper(),)).fetchone()
                        epss_score = float(epss_row[0]) if epss_row else None
                        kev_present = bool(kev_row) if kev_row is not None else None
                    risk_inputs.append((record["id"], finding["id"], RiskInputs(cvss=finding.get("cvss"), epss=epss_score, asset_criticality=asset.get("criticality"), kev=kev_present, internet_exposed=bool(asset.get("internet_exposed")))))
                except (TypeError, ValueError):
                    continue
        connection.executemany(
            "UPDATE assets SET last_successful_scan=?, updated_at=? WHERE id=?",
            [(observed_at, observed_at, asset_id) for asset_id in touched],
        )
    for record_id, finding_id, inputs in risk_inputs:
        result = persist_risk_assessment(record_id, finding_id, inputs, transaction=transaction)
        if result.get("severity") == "critical" or inputs.kev is True:
            recipients = transaction.execute(
                "SELECT id FROM users WHERE role='administrator' OR (role='security_analyst' AND id=?)",
                (scan["owner_id"],),
            )
            kind = "critical_finding" if result.get("severity") == "critical" else "kev_finding"
            alerts.extend((row[0], kind, record_id) for row in recipients)
    return created, alerts


def notify_inventory(alerts: list[tuple]) -> None:
    for recipient, kind, record_id in alerts:
        create_notification(recipient, kind, "Priority finding detected",
                            f"Finding record {record_id} requires review.", "finding", str(record_id))


def backfill_inventory() -> int:
    with get_connection() as connection:
        scan_ids = [row[0] for row in connection.execute("SELECT id FROM scans WHERE status = 'completed' ORDER BY id")]
    return sum(sync_scan_inventory(scan_id) for scan_id in scan_ids)

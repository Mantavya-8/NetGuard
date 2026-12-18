"""Relate historical findings to each owner's assets without replacing existing IDs."""
import sqlite3


def apply(connection: sqlite3.Connection) -> None:
    from database.assets import _get_or_create_asset

    connection.execute("""CREATE TABLE asset_findings(
        asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
        finding_record_id INTEGER NOT NULL REFERENCES finding_records(id) ON DELETE CASCADE,
        PRIMARY KEY(asset_id, finding_record_id))""")
    connection.execute("CREATE INDEX asset_findings_record ON asset_findings(finding_record_id)")
    connection.execute("""CREATE TRIGGER asset_count_insert AFTER INSERT ON asset_findings
        BEGIN UPDATE assets SET vulnerability_count=(
            SELECT COUNT(*) FROM asset_findings af JOIN finding_records fr ON fr.id=af.finding_record_id
            WHERE af.asset_id=NEW.asset_id AND fr.current_status IN ('open','in_progress','pending_verification','reopened')
        ) WHERE id=NEW.asset_id; END""")
    connection.execute("""CREATE TRIGGER asset_count_status AFTER UPDATE OF current_status ON finding_records
        BEGIN UPDATE assets SET vulnerability_count=(
            SELECT COUNT(*) FROM asset_findings af JOIN finding_records fr ON fr.id=af.finding_record_id
            WHERE af.asset_id=assets.id AND fr.current_status IN ('open','in_progress','pending_verification','reopened')
        ) WHERE id IN (SELECT asset_id FROM asset_findings WHERE finding_record_id=NEW.id); END""")
    rows = connection.execute(
        """SELECT f.host, s.target, s.owner_id, o.observed_at, o.finding_record_id, s.id
           FROM finding_observations o JOIN findings f ON f.id=o.finding_id
           JOIN scans s ON s.id=o.scan_id ORDER BY o.observed_at"""
    )
    for host, target, owner, observed, record, scan in rows:
        asset = _get_or_create_asset(connection, host or target, target, observed, owner)
        connection.execute("INSERT OR IGNORE INTO asset_findings VALUES(?,?)", (asset["id"], record))
        connection.execute(
            """UPDATE asset_services SET asset_id=? WHERE scan_id=? AND host IS ?
               AND asset_id IN (SELECT id FROM assets WHERE owner_id IS NOT ?)""",
            (asset["id"], scan, host, owner),
        )

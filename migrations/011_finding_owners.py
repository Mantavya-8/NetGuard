"""Keep ambiguous legacy tasks and history on the original admin-visible record."""
import sqlite3


def apply(connection: sqlite3.Connection) -> None:
    records = connection.execute(
        "SELECT id, fingerprint, title, cve_id FROM finding_records"
    ).fetchall()
    for record_id, fingerprint, title, cve in records:
        owners = connection.execute(
            """SELECT DISTINCT s.owner_id FROM finding_observations o
               JOIN scans s ON o.scan_id=s.id WHERE o.finding_record_id=?""",
            (record_id,),
        ).fetchall()
        for (owner,) in owners:
            key = f"{owner}:{fingerprint}"
            if len(owners) == 1:
                connection.execute(
                    "UPDATE finding_records SET owner_id=?, fingerprint=? WHERE id=?",
                    (owner, key, record_id),
                )
                continue
            new_id = connection.execute(
                """INSERT INTO finding_records(fingerprint, owner_id, title, cve_id)
                   VALUES(?,?,?,?) RETURNING id""",
                (key, owner, title, cve),
            ).fetchone()[0]
            connection.execute(
                """UPDATE finding_observations SET finding_record_id=?
                   WHERE finding_record_id=? AND scan_id IN
                   (SELECT id FROM scans WHERE owner_id IS ?)""",
                (new_id, record_id, owner),
            )
            connection.execute(
                """UPDATE risk_assessments SET finding_record_id=?
                   WHERE finding_record_id=? AND finding_id IN
                   (SELECT finding_id FROM finding_observations WHERE finding_record_id=?)""",
                (new_id, record_id, new_id),
            )
        if len(owners) > 1:
            connection.execute("UPDATE finding_records SET owner_id=NULL WHERE id=?", (record_id,))

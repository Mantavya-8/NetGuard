from contextlib import closing

import pytest

import database as db


def test_separate_owners(test_app):
    _, ids = test_app
    for role in ("admin", "analyst"):
        scan = db.create_scan("192.0.2.1", "quick", ids[role])
        db.add_finding(scan, {"title": "Shared", "host": "192.0.2.1", "cvss": 10})
        db.sync_scan_inventory(scan)
        if role == "admin":
            first = db.list_finding_records()[0]["id"]
            db.create_remediation(first, None, None, "private")
    analyst = ids["analyst"]
    assert len(db.list_risk_assessments(owner_id=analyst)) == 1
    assert not db.finding_record_access(first, analyst, "security_analyst")
    assert not db.list_remediation_tasks(owner_id=analyst)
    assert len(db.list_finding_records()) == 2

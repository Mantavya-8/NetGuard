from conftest import login
import database


def test_dashboard_filters_analytics_by_scan_owner(client, test_app):
    _app, ids = test_app
    for username, score in (("admin", 9.8), ("analyst", 4.2)):
        scan_id = database.create_scan("192.0.2.11", "quick", ids[username])
        database.add_finding(scan_id, {
            "host": "192.0.2.11", "port": 443, "protocol": "tcp", "cvss": score,
            "title": "Shared sample finding", "severity": "high" if score > 7 else "medium",
        })
        database.sync_scan_inventory(scan_id)
        database.audit_event(ids[username], f"{username}_event", "scan", str(scan_id), "success")

    assert client.get("/api/dashboard").status_code == 302
    assert login(client, "analyst", "Analyst-password-123").status_code == 302
    response = client.get("/api/dashboard")
    assert response.status_code == 200
    body = response.get_json()
    assert body["severity"] == {"medium": 1}
    assert sum(week["total"] for week in body["trend"]) == 1
    assert body["kpis"][0]["value"] == 1
    assert body["queue"]["queued"] == 1
    assert [finding["cvss"] for finding in body["priorities"]] == [4.2]
    assert "analyst_event" in {event["action"] for event in body["activity"]}
    assert "admin_event" not in {event["action"] for event in body["activity"]}

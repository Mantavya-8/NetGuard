import database


def test_completed_results_preserve_zero_cvss_and_expose_filter_data(client, login_as, test_app):
    _, ids = test_app
    scan_id = database.create_scan("192.0.2.12", "quick", ids["admin"])
    database.update_scan(scan_id, status="completed")
    database.add_finding(scan_id, {
        "host": "192.0.2.12",
        "severity": "info",
        "confidence": "informational",
        "cvss": 0.0,
        "title": "Documentation service",
    })

    login_as()
    response = client.get(f"/results/{scan_id}")
    assert response.status_code == 200
    assert b'data-filter="info"' in response.data
    assert b'data-sort-column="score"' in response.data
    assert b'data-score="0.0"' in response.data
    assert b"CVSS 0.0" in response.data
    assert b'role="tooltip"' in response.data

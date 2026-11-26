from __future__ import annotations

import json

import database
from assessment import assess_url
from exports import findings_csv
from risk import RiskInputs, score_risk
from scheduler import next_execution


def test_inventory_evidence_fingerprint_and_risk_are_persisted(test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    database.update_scan(scan_id, status="completed")
    database.add_finding(scan_id, {"host": "127.0.0.1", "port": 443, "protocol": "tcp", "service": "https", "title": "Weak TLS", "severity": "medium", "confidence": "confirmed", "cvss": 6.5, "evidence": "TLS 1.0"})
    database.sync_scan_inventory(scan_id)
    assets = database.list_assets()
    records = database.list_finding_records()
    assert assets[0]["primary_ip"] == "127.0.0.1"
    assert records[0]["current_status"] == "open"
    assert database.get_connection().execute("SELECT COUNT(*) FROM detection_evidence").fetchone()[0] == 1
    assert database.get_connection().execute("SELECT COUNT(*) FROM risk_assessments").fetchone()[0] == 1


def test_finding_lifecycle_rejects_invalid_transition(test_app):
    _app, ids = test_app
    scan_id = database.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    database.update_scan(scan_id, status="completed")
    database.add_finding(scan_id, {"host": "127.0.0.1", "title": "Test", "severity": "low", "confidence": "confirmed"})
    database.sync_scan_inventory(scan_id)
    record_id = database.list_finding_records()[0]["id"]
    database.set_finding_status(record_id, "in_progress", ids["admin"])
    database.set_finding_status(record_id, "pending_verification", ids["admin"])
    database.set_finding_status(record_id, "fixed", ids["admin"])
    assert database.list_finding_records()[0]["current_status"] == "fixed"
    try:
        database.set_finding_status(record_id, "false_positive", ids["admin"])
    except ValueError as error:
        assert "transition" in str(error)
    else:
        raise AssertionError("invalid finding transition was accepted")


def test_risk_score_is_explainable_and_missing_inputs_are_explicit():
    result = score_risk(RiskInputs(cvss=10, epss=1, asset_criticality=5, kev=True, internet_exposed=True))
    assert result["score"] == 100.0
    assert result["severity"] == "critical"
    assert result["breakdown"]["epss"]["available"] is True
    missing = score_risk(RiskInputs())
    assert missing["score"] is None
    assert missing["severity"] == "unknown"


def test_csv_export_neutralizes_formula_cells():
    output = findings_csv([{"title": "=SUM(A1:A2)", "host": "@host", "severity": "low"}])
    assert "'=SUM(A1:A2)" in output
    assert "'@host" in output


def test_schedule_calculation_and_safe_assessment_scope(monkeypatch):
    assert next_execution("daily").endswith("+00:00")
    scope = {"kind": "domain", "value": "example.test", "allow_private": 0, "exclusions": "[]"}
    monkeypatch.setattr("scope.socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr("assessment._resolved_addresses", lambda _hostname: ["93.184.216.34"])
    monkeypatch.setattr("assessment.socket.create_connection", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("offline test")))
    result = assess_url("https://example.test/", [scope])
    assert result["addresses"] == ["93.184.216.34"]
    assert result["error"] is not None


def test_queue_and_health_endpoints(client, login_as):
    assert client.get("/healthz").status_code == 200
    login_as()
    response = client.get("/api/assets")
    assert response.status_code == 200
    assert response.is_json

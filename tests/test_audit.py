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

def test_scope_overlap():
    from scope import authorize_target

    rule = dict(kind="cidr", value="192.0.2.0/28", allow_private=True, max_targets=16,
                exclusions='[{"kind":"cidr","value":"192.0.2.0/30"}]')
    with pytest.raises(ValueError):
        authorize_target(rule["value"], [rule], resolve_dns=False)
    assert authorize_target("192.0.2.8/30", [rule]) == rule

def test_destination_is_resolved_once(monkeypatch):
    import assessment
    import socket

    calls = []

    def resolve(*args, **kwargs):
        calls.append(args[0])
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    def blocked(endpoint, **kwargs):
        calls.append(endpoint)
        raise OSError("offline")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", blocked)
    result = assessment.assess_url("https://example.test/", [
        dict(kind="domain", value="example.test", allow_private=False)
    ])
    assert result["error"]
    assert calls == ["example.test", ("93.184.216.34", 443), ("93.184.216.34", 443)]

def test_sample_secret_rejected(tmp_path, monkeypatch):
    from netguard.config import Settings

    monkeypatch.setenv("NETGUARD_ENV", "production")
    monkeypatch.setenv("NETGUARD_SECRET_KEY", "replace-with-a-random-secret-at-least-32-characters")
    with pytest.raises(ValueError):
        Settings.from_env(tmp_path)

def test_demoted_schedule(test_app):
    from scheduler import run_due_schedules

    _, ids = test_app
    db.create_schedule(ids["admin"], "fixture", "127.0.0.1", "quick", "daily", "2000-01-01")
    db.create_user_with_role("other-admin", "unused", "administrator")
    db.update_user_role(ids["admin"], "viewer")
    run_due_schedules()
    assert not db.list_jobs()
    assert db.list_audit_events()[0]["outcome"] == "denied"

def test_offset_expiry():
    from datetime import datetime, timedelta, timezone
    from scope import _scope_expired

    local = timezone(timedelta(hours=5, minutes=30))
    past = (datetime.now(local) - timedelta(hours=1)).isoformat()
    assert _scope_expired({"expires_at": past})
    assert _scope_expired({"expires_at": "invalid"})

def test_reject_mixed_report(client, login_as):
    import io
    from conftest import csrf

    login_as()
    data = b"<report><result><host>127.0.0.1</host></result><result><host>192.0.2.2</host></result></report>"
    response = client.post("/import", data={"csrf_token": csrf(client, "/dashboard"),
                           "target": "127.0.0.1", "report": (io.BytesIO(data), "test.xml")})
    assert response.status_code == 400
    assert not db.list_scans()

def test_background_lock_recovery(monkeypatch, test_app):
    import sqlite3
    import scheduler
    import worker

    w = worker.ScanWorker(poll_seconds=0)
    runner = scheduler.ScheduleRunner(0)
    attempts = []

    def locked(*args):
        attempts.append(1)
        if len(attempts) == 1:
            raise sqlite3.OperationalError("database is locked")
        w._stop.set()
        runner.stop()
        return None

    monkeypatch.setattr(worker, "claim_next_job", locked)
    w.run()
    assert len(attempts) == 2
    attempts.clear()
    runner = scheduler.ScheduleRunner(0)
    monkeypatch.setattr(scheduler, "run_due_schedules", locked)
    runner.run()
    assert len(attempts) == 2

def test_stale_at_budget_is_terminal(test_app):
    _, ids = test_app
    scan = db.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    job = db.claim_next_job("lost")
    assert db.recover_stale_jobs(180) == 0
    with db.get_connection() as con:
        con.execute("UPDATE scan_jobs SET heartbeat_at=NULL WHERE id=?", (job["id"],))
    assert db.recover_stale_jobs(180) == 1
    assert db.get_scan(scan)["status"] == "failed"
    assert db.claim_next_job("replacement") is None

def test_cancel_queue_and_late_write(test_app):
    _, ids = test_app
    sid = db.create_scan("127.0.0.1", "quick", ids["admin"], ids["scope"])
    assert db.request_job_cancel(sid)
    job = db.get_job_for_scan(sid)
    assert job["state"] == "cancelled" and job["finished_at"]
    db.finish_job(job["id"], "completed")
    assert db.get_scan(sid)["status"] == "cancelled"

def test_import_rolls_back_partial_batch(test_app):
    import sqlite3

    _, ids = test_app
    with pytest.raises(sqlite3.IntegrityError):
        db.import_scan("fixture", "127.0.0.1", [{"title": "ok"}, {"title": None}], ids["admin"])
    assert not db.list_scans()
    sid = db.import_scan("fixture", "127.0.0.1", [{"title": "ok"}], ids["admin"])
    assert db.get_job_for_scan(sid)["state"] == "completed"
    assert db.claim_next_job() is None
    db.sync_scan_inventory(sid)
    assert len(db.list_risk_assessments()) == 1

def test_legacy_pages(tmp_path, monkeypatch):
    import sqlite3
    from database.dashboard import dashboard_snapshot

    path = tmp_path / "legacy.db"
    monkeypatch.setattr(db, "DB_PATH", path)
    with closing(sqlite3.connect(path)) as con:
        con.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
            CREATE TABLE scans(id INTEGER PRIMARY KEY, target TEXT, status TEXT);
            CREATE TABLE findings(id INTEGER PRIMARY KEY, scan_id INTEGER, title TEXT);
            INSERT INTO users VALUES(3, 'legacy', 'hash');
            INSERT INTO scans VALUES(1,'fixture','completed');
            INSERT INTO findings VALUES(2,1,'kept');
        """)
    db.init_db()
    db.init_db()
    assert db.list_users()[0]["role"] == "viewer"
    assert dashboard_snapshot(None)["kpis"][0]["value"] == 1
    assert db.get_scan(1)["findings"][0]["title"] == "kept"
    from migrations.__main__ import recover_admin
    recover_admin("legacy")
    assert db.get_user("legacy")["role"] == "administrator"
    with pytest.raises(ValueError):
        recover_admin("legacy")

def test_network_guard_is_installed(monkeypatch):
    import socket

    # A second barrier ensures the regression itself never makes a connection.
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [])
    with pytest.raises(AssertionError, match="External operation"):
        socket.create_connection(("example.invalid", 80))

def test_preflight_rejects_legacy_dependencies():
    from pathlib import Path
    import runpy

    checker = Path("check_environment.py")
    assert checker.exists(), "Missing offline environment validation"
    check = runpy.run_path(str(checker))["problems"]
    versions = {"Flask": "3.1.3", "pytest": "8.4.2", "defusedxml": "0.7.1", "waitress": "3.0.2"}
    assert check(versions.get) == ["reportlab>=4.0,<5.0", "pytest>=9.0.3,<10.0"]
    versions.update(reportlab="4.5.1", pytest="9.2.0")
    assert check(versions.get) == []

def test_first_and_last_admin(tmp_path, monkeypatch):
    from database import users

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "first.db")
    db.init_db()
    owner = db.create_user_with_role("one", "fixture", "administrator")
    with pytest.raises(ValueError):
        db.update_user_role(owner, "viewer")
    assert users.bootstrap_admin("other", "fixture") is False
    assert db.user_count() == 1
    db.create_user_with_role("another", "fixture", "administrator")
    db.update_user_role(owner, "viewer")
    assert db.get_user("one")["role"] == "viewer"

def test_private_audit_and_evidence(test_app):
    db.audit_event(None, "url_assessment", "url", "https://user:SENSITIVE@example.test/?token=SENSITIVE", "denied")
    assert "SENSITIVE" not in str(db.list_audit_events())
    scan = db.create_scan("fixture")
    db.add_finding(scan, {"title": "test", "evidence": "Authorization: Bearer SENSITIVE"})
    assert "SENSITIVE" not in str(db.get_scan(scan))

def test_bounded_capture(monkeypatch):
    import scanner
    import subprocess

    class Producer:
        returncode = 0

        def __init__(self, *args, stdout, **kwargs):
            if stdout != subprocess.PIPE:
                stdout.write(b"x" * (8 * 1024 * 1024 + 1))
                stdout.flush()

        def poll(self):
            return 0

        def communicate(self):
            return "x" * (8 * 1024 * 1024 + 1), ""

    monkeypatch.setattr(subprocess, "Popen", Producer)
    with pytest.raises(RuntimeError, match="output limit"):
        scanner._run_command(["fixture"], 1)

def test_once_schedule(client, login_as):
    import scheduler
    from conftest import csrf

    login_as()
    data = {"frequency": "once", "target": "127.0.0.1", "csrf_token": csrf(client, "/dashboard")}
    assert client.post("/api/schedules", data=data).status_code == 400
    data["next_run_at"] = "2001-01-01T06:00:00+05:30"
    assert client.post("/api/schedules", data=data).status_code == 201
    assert db.list_schedules()[0]["next_run_at"] == "2001-01-01T00:30:00+00:00"
    assert scheduler.run_due_schedules() == 1
    assert scheduler.run_due_schedules() == 0
    assert db.list_schedules()[0]["enabled"] == 0
    assert len(db.list_jobs()) == 1

def test_confidence_and_score_identity(monkeypatch):
    import cve_matcher
    from vulnerability import cvss_from_text, parse_nmap_xml

    assert cvss_from_text("CVSS: 10.0") == 10
    assert cvss_from_text("CVSS: 11.0") is None
    assert cvss_from_text("CVSS:3.1/AV:N") is None
    xml = ('<nmaprun><host><ports><port portid="80"><state state="open"/>'
           '<script output="NOT VULNERABLE CVE-2020-1234"/></port></ports></host></nmaprun>')
    record = parse_nmap_xml(xml, False)[0]
    assert record["confidence"] != "confirmed"
    record.update(cpe="fixture", cvss=0.0)
    monkeypatch.setattr(cve_matcher, "match_cpe", lambda cpe: ("CVE-2020-4321", 9.9))
    cve_matcher.enrich_findings([record])
    assert (record["cvss"], record["cve_id"]) == (0, "CVE-2020-1234")

def test_intelligence_outage(test_app, monkeypatch, caplog):
    import cve_matcher
    import risk

    def offline(*args, **kwargs):
        raise OSError("fixture")

    monkeypatch.setattr(cve_matcher, "urlopen", offline)
    monkeypatch.setattr(risk, "urlopen", offline)
    monkeypatch.setattr(risk.time, "sleep", lambda delay: None)
    assert risk.refresh_epss("CVE-2020-1234") is None
    assert risk.refresh_kev_catalog() == 0
    row = {"cpe": "fixture", "title": "service"}
    cve_matcher.enrich_findings([row])
    assert "unavailable" in caplog.text.lower()
    assert "unavailable" in row["evidence"].lower()

def test_asset_counts_and_identity(test_app):
    _, ids = test_app
    records = [{"host": host, "title": "Service", "port": 443, "protocol": "tcp"}
               for host in ["192.0.2.1", "192.0.2.2"]]
    for uid in (ids["admin"], ids["analyst"]):
        db.import_scan("fixture", "fixture", records, uid)
        assert [row["vulnerability_count"] for row in db.list_assets(owner_id=uid)] == [1, 1]
    db.import_scan("fixture", "a.test", [{"host": "", "title": "Fallback"}], ids["admin"])
    db.import_scan("fixture", "b.test", [{"host": "", "title": "Fallback"}], ids["admin"])
    assert len(db.list_finding_records(owner_id=ids["admin"])) == 4

def test_weak_recurrence(test_app):
    _, ids = test_app
    item = {"title": "test", "host": "fixture", "confidence": "possible"}
    db.import_scan("fixture", "fixture", [item], ids["admin"])
    record = db.list_finding_records()[0]["id"]
    db.set_finding_status(record, "fixed", ids["admin"])
    db.import_scan("fixture", "fixture", [item], ids["admin"])
    assert db.list_finding_records()[0]["current_status"] == "fixed"
    with db.get_connection() as con:
        con.execute("UPDATE finding_records SET updated_at='2000-01-01' WHERE id=?", (record,))
    db.import_scan("fixture", "fixture", [dict(item, confidence="confirmed")], ids["admin"])
    assert db.list_finding_records()[0]["current_status"] == "reopened"

def test_dashboard_upload(client, login_as):
    import io
    from conftest import csrf

    login_as()
    data = b"<report><result><host>127.0.0.1</host></result></report>"
    response = client.post("/import", data={"csrf_token": csrf(client, "/dashboard"),
                           "report": (io.BytesIO(data), "report.xml")})
    assert response.status_code == 302
    assert db.list_scans()[0]["target"] == "127.0.0.1"

def test_mixed_families():
    from scope import authorize_target

    rules = [dict(kind="cidr", value=value, allow_private=True)
             for value in ("192.0.2.0/24", "2001:db8::/64")]
    assert authorize_target("2001:db8::1", rules) == rules[1]
    assert authorize_target("192.0.2.1", rules[::-1]) == rules[0]

def test_cookie_boundaries(monkeypatch):
    from email.message import Message
    from unittest.mock import MagicMock
    import assessment

    conn = MagicMock()
    response = conn.getresponse.return_value.__enter__.return_value
    response.headers = Message()
    response.status = 200
    response.read.return_value = b""
    monkeypatch.setattr(assessment, "HTTPConnection", lambda *a, **kw: conn)
    monkeypatch.setattr(assessment.socket, "create_connection", lambda *a, **kw: MagicMock())

    def warnings():
        result = assessment.assess_url("http://127.0.0.1", [
            {"kind": "ip", "value": "127.0.0.1", "allow_private": 1}
        ])
        return [f for f in result["findings"] if f["title"].startswith("Cookie")]

    assert warnings() == []
    response.headers.add_header("Set-Cookie", "a=secret; Expires=Fri, 01 Jan 2038 00:00:00 GMT; Secure; HttpOnly")
    response.headers.add_header("Set-Cookie", "b=securehttponly")
    assert len(warnings()) == 1
    assert "secret" not in str(warnings())

def test_csv_control_prefixes():
    from exports import safe_csv_value

    for value in ("  =1", "\t+1", "\r@name", "\n-2", "\ufeff=1"):
        assert safe_csv_value(value) == "'" + value
    assert safe_csv_value("ordinary\nvalue") == "ordinary\nvalue"

def test_oversized_pdf_page(client, login_as, test_app):
    _, ids = test_app
    sid = db.create_scan("fixture", "quick", ids["admin"])
    db.add_finding(sid, {"title": "Report", "description": "synthetic description " * 1300})
    login_as()
    response = client.get(f"/reports/{sid}")
    assert response.status_code == 200
    assert response.data.startswith(b"%PDF")
    assert response.data.count(b"/Type /Page") > 2

def test_compact_header_controls(client, login_as):
    login_as()
    page = client.get("/dashboard").get_data(as_text=True)
    assert 'aria-label="Account menu for admin"' in page
    assert 'aria-label="Notifications"' in page

def test_read_only_actions(client, login_as):
    login_as("viewer", "Viewer-password-123")
    for view, action in [("assets", "asset-update"), ("remediation", "remediation-create")]:
        page = client.get("/workspace/" + view)
        assert page.status_code == 200
        assert action.encode() not in page.data

def test_registration_and_tags(client, login_as, monkeypatch, test_app):
    import json
    from conftest import csrf

    monkeypatch.setenv("NETGUARD_ALLOW_PUBLIC_REGISTRATION", "1")
    assert b"at least 12 characters" in client.get("/register").data
    login_as()
    db.import_scan("test", "fixture", [{"title": "sample"}], test_app[1]["admin"])
    asset = db.list_assets()[0]
    response = client.post(f"/api/assets/{asset['id']}", data={
        "csrf_token": csrf(client, "/dashboard"), "tags": "web, test, web",
    })
    assert response.status_code == 200
    assert json.loads(db.list_assets()[0]["tags"]) == ["web", "test"]

def test_queue_filter_and_asset_validation(test_app, client, login_as):
    from conftest import csrf

    _, ids = test_app
    db.import_scan("fixture", "owned", [{"title": "sample"}], ids["analyst"])
    asset = db.list_assets()[0]["id"]
    with db.get_connection() as con:
        for index in range(52):
            sid = con.execute("INSERT INTO scans(target,owner_id) VALUES('other',?) RETURNING id",
                              (ids["admin"],)).fetchone()[0]
            con.execute("INSERT INTO scan_jobs(scan_id) VALUES(?)", (sid,))
    login_as("analyst", "Analyst-password-123")
    assert len(client.get("/api/scan-queue").json) == 1
    token = csrf(client, "/dashboard")
    for value in ("no", "0", "6"):
        assert client.post(f"/api/assets/{asset}", data={"criticality": value, "csrf_token": token}).status_code == 400

def test_invalid_feed_metrics(test_app, monkeypatch):
    import risk
    import cve_matcher

    entry = {"cve": {"id": "CVE-2020-1234", "metrics": {
        "cvssMetricV31": [{"cvssData": {"baseScore": 99}}],
        "cvssMetricV30": [{"cvssData": {"baseScore": 0}}],
    }, "weaknesses": []}}
    monkeypatch.setattr(risk, "_json_request", lambda *a: {"vulnerabilities": [entry]})
    assert cve_matcher._score(entry) == 0
    assert risk.refresh_cve("CVE-2020-1234")["cvss"] == 0
    assert risk.refresh_cve("CVE-2020-4321") is None

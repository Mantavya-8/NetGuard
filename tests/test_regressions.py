from __future__ import annotations

from pathlib import Path

import database
from importers import parse_security_report, validate_xml_bytes
from report_generator import write_report
from vulnerability import parse_nmap_xml


def test_existing_database_shape_and_counts_are_preserved(test_app):
    _app, ids = test_app
    assert database.user_count() == 3
    assert database.get_scope(ids["scope"])["allow_private"] == 1


def test_nmap_parser_still_parses_open_service():
    xml = '<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Test" version="1.0"/></port></ports></host></nmaprun>'
    findings = parse_nmap_xml(xml)
    assert findings[0]["port"] == 80
    assert findings[0]["service"] == "http"


def test_xml_import_and_pdf_report_regression(tmp_path):
    xml = b'<report><result><host>127.0.0.1</host><port>80/tcp</port><severity>4</severity><description>Header finding</description></result></report>'
    validate_xml_bytes(xml)
    path = tmp_path / "report.xml"
    path.write_bytes(xml)
    source, findings = parse_security_report(path)
    assert source == "OpenVAS import"
    assert findings[0]["port"] == 80
    report = write_report({"id": 1, "target": "127.0.0.1", "status": "completed", "findings": findings}, tmp_path / "reports")
    assert Path(report).exists()

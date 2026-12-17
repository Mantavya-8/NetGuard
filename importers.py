from __future__ import annotations

from pathlib import Path
from defusedxml import ElementTree


def validate_xml_bytes(data: bytes) -> None:
    if not data or len(data) > 5 * 1024 * 1024:
        raise ValueError("XML report is empty or too large")
    upper = data[: min(len(data), 1024 * 1024)].upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper or b"SYSTEM" in upper:
        raise ValueError("XML entities and external document definitions are not allowed")
    try:
        ElementTree.fromstring(data)
    except Exception as error:
        raise ValueError("Uploaded report is not well-formed XML") from error


def _severity(value: str) -> str:
    try:
        score = float(value)
        if score >= 9:
            return "critical"
        if score >= 7:
            return "high"
        if score >= 4:
            return "medium"
        return "low"
    except ValueError:
        value = value.lower()
        return value if value in {"critical", "high", "medium", "low"} else "info"


def parse_security_report(path: Path) -> tuple[str, list[dict[str, object]]]:
    root = ElementTree.parse(path).getroot()
    if root.find("./Report/ReportHost") is not None or root.tag.lower().endswith(
        "nessusclientdata_v2"
    ):
        findings = []
        hosts = root.findall(".//ReportHost")
        for host in hosts:
            target = host.get("name", "imported-host")
            for item in host.findall("ReportItem"):
                cve = item.findtext("cve") or ""
                findings.append(
                    {
                        "host": target,
                        "port": int(item.get("port", 0) or 0),
                        "protocol": item.get("protocol", "tcp"),
                        "service": item.get("svc_name", "unknown"),
                        "product": item.findtext("plugin_name") or "",
                        "version": "",
                        "cpe": "",
                        "cve_id": cve,
                        "cvss": float(
                            item.findtext("cvss3_base_score")
                            or item.findtext("cvss_base_score")
                            or 0
                        ),
                        "severity": _severity(item.get("risk_factor", "info")),
                        "title": item.findtext("plugin_name") or "Nessus finding",
                        "description": item.findtext("description") or "",
                        "evidence": item.findtext("plugin_output") or "",
                    }
                )
        return "Nessus import", findings
    findings = []
    if root.tag not in {"report", "get_reports_response"}:
        raise ValueError("Unsupported XML report format")
    for result in root.findall(".//result"):
        host = result.findtext("host") or "imported-host"
        port_text = result.findtext("port") or "0"
        port = int(port_text.split("/")[0]) if port_text.split("/")[0].isdigit() else 0
        refs = [
            ref.get("id", "")
            for ref in result.findall(".//ref")
            if ref.get("type") == "cve"
        ]
        nvt = result.find("nvt")
        findings.append(
            {
                "host": host,
                "port": port,
                "protocol": "tcp",
                "service": port_text.split("/")[-1],
                "product": "",
                "version": "",
                "cpe": "",
                "cve_id": refs[0] if refs else "",
                "cvss": float(result.findtext("severity") or 0),
                "severity": _severity(result.findtext("severity") or "info"),
                "title": (nvt.findtext("name") if nvt is not None else None)
                or "OpenVAS finding",
                "description": result.findtext("description") or "",
                "evidence": result.findtext("threat") or "",
            }
        )
    return "OpenVAS import", findings

def validate_inventory(findings: list[dict], scopes: list[dict]) -> None:
    import json
    import math

    from scope import authorize_target

    if not findings:
        raise ValueError("The report contains no supported findings")
    hosts: dict[int, set[str]] = {}
    for finding in findings:
        host = str(finding["host"]).strip()
        if not host or "/" in host or host == "imported-host":
            raise ValueError("Each finding requires one host")
        rule = authorize_target(host, scopes, resolve_dns=False)
        observed = hosts.setdefault(rule["id"], set())
        observed.add(host.lower().rstrip("."))
        if len(observed) > rule["max_targets"]:
            raise ValueError("Report exceeds the scope host limit")
        port = int(finding.get("port") or 0)
        ports = json.loads(rule.get("approved_ports") or "[]")
        if not 0 <= port <= 65535 or (ports and port not in ports):
            raise ValueError("Report contains an unapproved port")
        score = finding.get("cvss")
        if score is not None and (not math.isfinite(score) or not 0 <= score <= 10):
            raise ValueError("Invalid report score")

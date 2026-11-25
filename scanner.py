from __future__ import annotations

import ipaddress
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from database import add_finding, update_scan
from vulnerability import parse_nmap_xml, parse_socket_finding
from cve_matcher import enrich_findings

COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    135: "msrpc",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    8080: "http-proxy",
}


def validate_target(target: str) -> str:
    target = target.strip()
    if not target or len(target) > 253 or any(char in target for char in "\r\n;|&"):
        raise ValueError("Enter a valid hostname or IP address.")
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        if not all(part and len(part) <= 63 for part in target.split(".")):
            raise ValueError("Enter a valid hostname or IP address.")
    return target


def nmap_path() -> str | None:
    project_dir = Path(__file__).resolve().parent
    candidates = [
        project_dir.parent.parent / "nmap" / "nmap.exe",
        project_dir.parent.parent / "nmap" / "nmap",
        project_dir.parent / "nmap" / "nmap.exe",
        project_dir.parent / "nmap" / "nmap",
        project_dir.parent / "nmap.exe",
        project_dir.parent / "nmap",
        Path(shutil.which("nmap") or "__missing__"),
    ]
    return next((str(path) for path in candidates if path.exists()), None)


def run_nmap(target: str, deep: bool = True) -> list[dict[str, object]]:
    executable = nmap_path()
    if not executable:
        return []
    # -Pn is important for lab VMs such as Metasploitable: they may expose TCP
    # services while dropping ICMP/host-discovery probes.
    service_scan = subprocess.run(
        [executable, "-Pn", "-sV", "-T4", "-oX", "-", target],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if service_scan.returncode not in (0, 1):
        raise RuntimeError(service_scan.stderr.strip() or "Nmap service scan failed.")

    services = parse_nmap_xml(service_scan.stdout)
    open_ports = sorted({int(item["port"]) for item in services if item.get("port")})
    if not deep or not open_ports:
        return services

    # Vulnerability scripts can hang on intentionally vulnerable lab services.
    # Run them only on known open ports and keep service results if they time out.
    try:
        vulnerability_scan = subprocess.run(
            [
                executable,
                "-Pn",
                "-sV",
                "--script",
                "vuln",
                "--script-timeout",
                "20s",
                "--host-timeout",
                "120s",
                "-T4",
                "-p",
                ",".join(str(port) for port in open_ports),
                "-oX",
                "-",
                target,
            ],
            capture_output=True,
            text=True,
            timeout=150,
            check=False,
        )
        if vulnerability_scan.returncode in (0, 1):
            services.extend(
                parse_nmap_xml(vulnerability_scan.stdout, include_services=False)
            )
    except subprocess.TimeoutExpired:
        pass
    return services


def discover_hosts(network: str) -> list[str]:
    executable = nmap_path()
    if not executable:
        return []
    completed = subprocess.run(
        [executable, "-sn", "-oX", "-", network],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if completed.returncode not in (0, 1):
        raise RuntimeError(completed.stderr.strip() or "Host discovery failed.")
    from xml.etree import ElementTree

    root = ElementTree.fromstring(completed.stdout)
    return [
        address.get("addr", "")
        for host in root.findall("host")
        if host.find("status").get("state") == "up"
        for address in host.findall("address")
        if address.get("addrtype") in ("ipv4", "ipv6")
    ]


def run_socket_fallback(target: str) -> list[dict[str, object]]:
    findings = []
    for port, service in COMMON_PORTS.items():
        try:
            with socket.create_connection((target, port), timeout=0.6) as connection:
                connection.settimeout(0.3)
                try:
                    banner = connection.recv(256).decode("utf-8", errors="replace")
                except TimeoutError:
                    banner = ""
                findings.append(parse_socket_finding(port, service, banner))
        except (OSError, TimeoutError):
            pass
    return findings


def execute_scan(scan_id: int, raw_target: str, mode: str = "quick") -> None:
    target = validate_target(raw_target)
    now = lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    deep = mode == "deep"
    update_scan(
        scan_id,
        status="running",
        mode=mode,
        progress=5,
        progress_message="Preparing scan",
        started_at=now(),
    )
    try:
        try:
            network = ipaddress.ip_network(target, strict=False)
            if network.num_addresses > 1:
                update_scan(
                    scan_id, progress=15, progress_message="Discovering active hosts"
                )
                targets = discover_hosts(target)
            else:
                targets = [target]
        except ValueError:
            # Hostnames are valid scan targets but are not valid ip_network values.
            targets = [target]
        findings: list[dict[str, object]] = []
        total_targets = max(len(targets), 1)
        for index, host in enumerate(targets, start=1):
            progress = 20 + int((index - 1) / total_targets * 65)
            update_scan(
                scan_id,
                progress=progress,
                progress_message=f"Scanning {host} ({index}/{total_targets})",
            )
            findings.extend(run_nmap(host, deep=deep) or run_socket_fallback(host))
        update_scan(scan_id, progress=90, progress_message="Matching findings with NVD")
        findings = enrich_findings(findings)
        for finding in findings:
            add_finding(scan_id, finding)
        update_scan(
            scan_id,
            status="completed",
            progress=100,
            progress_message="Scan completed",
            completed_at=now(),
        )
    except Exception as error:
        update_scan(
            scan_id,
            status="failed",
            progress=100,
            progress_message="Scan failed",
            completed_at=now(),
            error=str(error),
        )

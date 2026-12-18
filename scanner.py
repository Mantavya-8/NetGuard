from __future__ import annotations

import ipaddress
import os
import shutil
import logging
import sqlite3
import signal
import socket
import subprocess
import json
import time
from tempfile import TemporaryFile
from datetime import datetime, timezone
from pathlib import Path

from database.scopes import execution_scopes
from database import add_finding, is_job_cancel_requested, update_scan
from scope import authorize_target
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


class ScanCancelled(RuntimeError):
    """Raised when a queued scan requests cancellation during a subprocess."""


def _terminate_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    if os.name == "nt":
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT)
            process.wait(timeout=1)
            return
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        process.terminate()
        process.wait(timeout=1)
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
        except OSError:
            pass


def _run_command(command: list[str], timeout: float, job_id: int | None = None) -> subprocess.CompletedProcess[str]:
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
    limit = 8 * 1024 * 1024
    with TemporaryFile() as output, TemporaryFile() as errors:
        process = subprocess.Popen(command, stdout=output, stderr=errors, creationflags=creationflags)
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                if job_id is not None and is_job_cancel_requested(job_id):
                    raise ScanCancelled("Scan cancelled")
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(command, timeout)
                if any(os.fstat(stream.fileno()).st_size > limit for stream in (output, errors)):
                    raise RuntimeError("Assessment output limit exceeded")
                time.sleep(0.2)
            captured = []
            for stream in (output, errors):
                stream.seek(0)
                data = stream.read(limit + 1)
                if len(data) > limit:
                    raise RuntimeError("Assessment output limit exceeded")
                captured.append(data.decode("utf-8", errors="replace"))
            return subprocess.CompletedProcess(command, process.returncode, *captured)
        finally:
            if process.poll() is None:
                _terminate_process(process)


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


def run_nmap(target: str, deep: bool = True, approved_ports: list[int] | None = None, job_id: int | None = None) -> list[dict[str, object]]:
    executable = nmap_path()
    if not executable:
        return []
    # -Pn is important for lab VMs such as Metasploitable: they may expose TCP
    # services while dropping ICMP/host-discovery probes.
    command = [executable, "-Pn", "-sV", "-T4"]
    if approved_ports:
        command.extend(["-p", ",".join(str(port) for port in approved_ports)])
    command.extend(["-oX", "-", target])
    service_scan = _run_command(command, 120, job_id)
    if service_scan.returncode not in (0, 1):
        raise RuntimeError(service_scan.stderr.strip() or "Nmap service scan failed.")

    services = parse_nmap_xml(service_scan.stdout)
    open_ports = sorted({int(item["port"]) for item in services if item.get("port")})
    if not deep or not open_ports:
        return services

    # Vulnerability scripts can hang on intentionally vulnerable lab services.
    # Run them only on known open ports and keep service results if they time out.
    try:
        vulnerability_scan = _run_command(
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
            ], 150, job_id
        )
        if vulnerability_scan.returncode in (0, 1):
            services.extend(
                parse_nmap_xml(vulnerability_scan.stdout, include_services=False)
            )
    except subprocess.TimeoutExpired:
        for item in services:
            item["evidence"] = f"{item.get('evidence', '')} [Partial assessment: stage timed out]"
    return services


def discover_hosts(network: str, job_id: int | None = None) -> list[str]:
    executable = nmap_path()
    if not executable:
        return []
    completed = _run_command([executable, "-sn", "-oX", "-", network], 180, job_id)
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


def run_socket_fallback(target: str, approved_ports: list[int] | None = None, job_id: int | None = None) -> list[dict[str, object]]:
    findings = []
    ports = approved_ports or list(COMMON_PORTS)
    for port in ports:
        service = COMMON_PORTS.get(port, "unknown")
        if job_id is not None and is_job_cancel_requested(job_id):
            raise ScanCancelled("Scan cancelled")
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


def execute_scan(scan_id: int, raw_target: str, mode: str = "quick", job_id: int | None = None) -> None:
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
        # Milestone 1 re-check: the target must still be covered immediately
        # before work starts. Persistent job recovery belongs to Milestone 2.
        from database import get_connection
        with get_connection() as connection:
            scan = connection.execute("SELECT scope_id, owner_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
            scope = connection.execute("SELECT * FROM authorized_scopes WHERE id = ?", (scan[0],)).fetchone() if scan and scan[0] else None
        if scope is None:
            raise ValueError("Scan has no valid authorized scope")
        if not any(item["id"] == scope["id"] for item in execution_scopes(scan["owner_id"])):
            raise ValueError("Scope is no longer authorized")
        approved: list[str] = []
        authorize_target(target, [dict(scope)], approved=approved)
        if len(approved) != 1:
            raise ValueError("Ambiguous hostname. Require a single approved destination.")
        target = approved[0]
        scope_data = dict(scope)
        approved_ports = [int(port) for port in json.loads(scope_data.get("approved_ports") or "[]")]
        if any(port not in COMMON_PORTS and not 1 <= port <= 65535 for port in approved_ports):
            raise ValueError("Scope contains an invalid approved port")
        try:
            network = ipaddress.ip_network(target, strict=False)
            if network.num_addresses > 1:
                update_scan(
                    scan_id, progress=15, progress_message="Discovering active hosts"
                )
                targets = discover_hosts(target, job_id)
            else:
                targets = [target]
        except ValueError:
            # Hostnames are valid scan targets but are not valid ip_network values.
            targets = [target]
        max_targets = int(scope_data.get("max_targets") or 1)
        if len(targets) > max_targets:
            raise ValueError("Resolved target count exceeds the authorized scope limit")
        findings: list[dict[str, object]] = []
        total_targets = max(len(targets), 1)
        for index, host in enumerate(targets, start=1):
            if len(targets) > 1 or host != target:
                if ipaddress.ip_address(host) not in network:
                    raise ValueError("Unexpected discovery result")
                authorize_target(host, [scope_data], resolve_dns=False)
            if job_id is not None and is_job_cancel_requested(job_id):
                update_scan(scan_id, status="cancelled", progress_message="Scan cancelled")
                return
            progress = 20 + int((index - 1) / total_targets * 65)
            update_scan(
                scan_id,
                progress=progress,
                progress_message=f"Scanning {host} ({index}/{total_targets})",
            )
            if job_id is None:
                # Preserve the small adapter signature used by integrations
                # and tests that call execute_scan directly.
                nmap_findings = run_nmap(host, deep=deep, approved_ports=approved_ports)
            else:
                nmap_findings = run_nmap(host, deep=deep, approved_ports=approved_ports, job_id=job_id)
            findings.extend(nmap_findings or run_socket_fallback(host, approved_ports, job_id))
        if approved_ports:
            findings = [finding for finding in findings if not finding.get("port") or int(finding["port"]) in approved_ports]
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
    except ScanCancelled:
        update_scan(scan_id, status="cancelled", progress=100, progress_message="Scan cancelled", completed_at=now())
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, sqlite3.Error) as error:
        logging.warning("Assessment %s failed (%s)", scan_id, type(error).__name__)
        update_scan(
            scan_id,
            status="failed",
            progress=100,
            progress_message="Scan failed",
            completed_at=now(),
            error=f"Assessment failed ({type(error).__name__}). Review the job and authorization.",
        )

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from urllib.parse import ParseResult, urlparse

from redaction import origin, redact
from scope import authorize_target


def _resolved_addresses(hostname: str) -> list[str]:
    return sorted({item[4][0] for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)})


def _assert_safe_destination(url: str, scopes: list[dict]) -> tuple[ParseResult, list[str]]:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None or parsed.password is not None or '\\' in parsed.netloc:
        raise ValueError("Only http and https URLs without embedded credentials are supported")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError("Invalid destination port")
    addresses: list[str] = []
    matched_scope = authorize_target(parsed.hostname, scopes, approved=addresses)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    approved_ports = json.loads(matched_scope.get("approved_ports") or "[]")
    if approved_ports and port not in {int(item) for item in approved_ports}:
        raise ValueError("URL port is not approved by the authorized scope")
    if len(addresses) != 1:
        raise ValueError("Ambiguous destination")
    ipaddress.ip_address(addresses[0])
    return parsed, addresses


def _tls_findings(hostname: str, address: str, port: int, timeout: float = 5.0) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as connection:
                certificate = connection.getpeercert()
                not_after = certificate.get("notAfter")
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    if expiry <= datetime.now(timezone.utc):
                        findings.append({"title": "TLS certificate expired", "severity": "high", "confidence": "confirmed", "evidence": not_after})
                    elif (expiry - datetime.now(timezone.utc)).days <= 30:
                        findings.append({"title": "TLS certificate expires within 30 days", "severity": "medium", "confidence": "confirmed", "evidence": not_after})
                san = [value for kind, value in certificate.get("subjectAltName", []) if kind == "DNS"]
                return findings + [{"title": "TLS certificate inspected", "severity": "info", "confidence": "confirmed", "evidence": json.dumps({"issuer": certificate.get("issuer"), "subject_alt_names": san, "protocol": connection.version(), "cipher": connection.cipher()})}]
    except ssl.SSLCertVerificationError as error:
        findings.append({"title": "TLS certificate trust or hostname validation failed", "severity": "high", "confidence": "confirmed", "evidence": str(error)[:1000]})
    except (OSError, ssl.SSLError) as error:
        findings.append({"title": "TLS assessment unavailable", "severity": "info", "confidence": "low", "evidence": str(error)[:1000]})
    return findings


def assess_url(url: str, scopes: list[dict], timeout: float = 8.0) -> dict[str, object]:
    parsed, addresses = _assert_safe_destination(url, scopes)
    hostname = parsed.hostname
    assert hostname is not None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    connection = HTTPConnection(hostname, port, timeout=timeout)
    connection.auto_open = False
    response = None
    body = ""
    error = None
    try:
        connection.sock = socket.create_connection((addresses[0], port), timeout=timeout)
        if parsed.scheme == "https":
            connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=hostname)
        path = parsed._replace(scheme="", netloc="", fragment="").geturl() or "/"
        connection.request("GET", path if path.startswith("/") else "/" + path,
                           headers={"User-Agent": "NetGuard/2.0 security assessment", "Host": parsed.netloc})
        with connection.getresponse() as response:
            body = response.read(65536).decode("utf-8", errors="replace")
    except (HTTPException, OSError) as exc:
        error = type(exc).__name__
    finally:
        connection.close()
    headers = {key.lower(): value for key, value in (response.headers.items() if response else [])}
    findings: list[dict[str, object]] = []
    if parsed.scheme == "https":
        findings.extend(_tls_findings(hostname, addresses[0], port))
    if error:
        return {"url": origin(url), "addresses": addresses, "status": None, "headers": {}, "findings": findings, "error": error}
    required = {"content-security-policy": "medium", "strict-transport-security": "medium", "x-content-type-options": "low", "x-frame-options": "low", "referrer-policy": "low"}
    for header, severity in required.items():
        if header not in headers:
            findings.append({"title": f"Missing {header}", "severity": severity, "confidence": "confirmed", "evidence": f"Response did not include {header}"})
    if headers.get("server") and any(char.isdigit() for char in headers["server"]):
        findings.append({"title": "Server version disclosure", "severity": "low", "confidence": "confirmed", "evidence": headers["server"][:200]})
    if "access-control-allow-origin" in headers and headers["access-control-allow-origin"].strip() == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        findings.append({"title": "Potentially unsafe credentialed CORS configuration", "severity": "high", "confidence": "confirmed", "evidence": "Access-Control-Allow-Origin: * with credentials enabled"})
    for cookie in response.headers.get_all("Set-Cookie", []):
        flags = {item.strip().lower() for item in cookie.split(";")[1:]}
        if not {"secure", "httponly"}.issubset(flags):
            findings.append({"title": "Cookie missing security attribute", "severity": "low", "confidence": "possible", "evidence": "Cookie attributes incomplete"})
    if 300 <= getattr(response, "status", 0) < 400 and response.headers.get("location"):
        findings.append({"title": "Redirect observed and not followed", "severity": "info", "confidence": "confirmed", "evidence": origin(response.headers["location"])})
    return {"url": origin(url), "addresses": addresses, "status": getattr(response, "status", None), "headers": {key: redact(value) for key, value in headers.items() if key in required or key in {"server", "content-type"}}, "body_sample": redact(body[:1000]), "findings": findings, "error": None}

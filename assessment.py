from __future__ import annotations

import ipaddress
import json
import socket
import ssl
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from scope import authorize_target


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _resolved_addresses(hostname: str) -> list[str]:
    return sorted({item[4][0] for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)})


def _assert_safe_destination(url: str, scopes: list[dict]) -> tuple[object, list[str]]:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Only http and https URLs without embedded credentials are supported")
    if parsed.port and not 1 <= parsed.port <= 65535:
        raise ValueError("Invalid destination port")
    matched_scope = authorize_target(parsed.hostname, scopes)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    approved_ports = json.loads(matched_scope.get("approved_ports") or "[]")
    if approved_ports and port not in {int(item) for item in approved_ports}:
        raise ValueError("URL port is not approved by the authorized scope")
    addresses = _resolved_addresses(parsed.hostname)
    if not addresses:
        raise ValueError("Destination did not resolve")
    for address in addresses:
        try:
            ipaddress.ip_address(address)
        except ValueError as error:
            raise ValueError("Destination resolved to an invalid address") from error
        parsed_address = ipaddress.ip_address(address)
        if (parsed_address.is_private or parsed_address.is_loopback or parsed_address.is_link_local or parsed_address.is_reserved) and not any(scope.get("allow_private") for scope in scopes):
            raise ValueError("Resolved destination is private or link-local")
    return parsed, addresses


def _tls_findings(hostname: str, port: int, timeout: float = 5.0) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as raw:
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
    request = Request(url, headers={"User-Agent": "NetGuard/2.0 security assessment"}, method="GET")
    opener = build_opener(_NoRedirect())
    response = None
    body = ""
    error = None
    try:
        response = opener.open(request, timeout=timeout)
        body = response.read(65536).decode("utf-8", errors="replace")
    except HTTPError as exc:
        response = exc
        body = exc.read(65536).decode("utf-8", errors="replace")
    except (URLError, OSError) as exc:
        error = str(exc)
    headers = {key.lower(): value for key, value in (response.headers.items() if response else [])}
    findings: list[dict[str, object]] = []
    if parsed.scheme == "https":
        findings.extend(_tls_findings(parsed.hostname, parsed.port or 443))
    if error:
        return {"url": url, "addresses": addresses, "status": None, "headers": {}, "findings": findings, "error": error}
    required = {"content-security-policy": "medium", "strict-transport-security": "medium", "x-content-type-options": "low", "x-frame-options": "low", "referrer-policy": "low"}
    for header, severity in required.items():
        if header not in headers:
            findings.append({"title": f"Missing {header}", "severity": severity, "confidence": "confirmed", "evidence": f"Response did not include {header}"})
    if headers.get("server") and any(char.isdigit() for char in headers["server"]):
        findings.append({"title": "Server version disclosure", "severity": "low", "confidence": "confirmed", "evidence": headers["server"][:200]})
    if "access-control-allow-origin" in headers and headers["access-control-allow-origin"].strip() == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        findings.append({"title": "Potentially unsafe credentialed CORS configuration", "severity": "high", "confidence": "confirmed", "evidence": "Access-Control-Allow-Origin: * with credentials enabled"})
    for cookie in headers.get("set-cookie", "").split(","):
        lower = cookie.lower()
        if "secure" not in lower or "httponly" not in lower:
            findings.append({"title": "Cookie missing security attribute", "severity": "low", "confidence": "possible", "evidence": cookie[:500]})
    if 300 <= getattr(response, "status", 0) < 400 and response.headers.get("location"):
        findings.append({"title": "Redirect observed and not followed", "severity": "info", "confidence": "confirmed", "evidence": response.headers["location"][:500]})
    return {"url": url, "addresses": addresses, "status": getattr(response, "status", None), "headers": headers, "body_sample": body[:1000], "findings": findings, "error": None}

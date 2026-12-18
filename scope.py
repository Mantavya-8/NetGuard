from __future__ import annotations

import ipaddress
import json
import socket
from datetime import datetime, timezone


BLOCKED_METADATA = ipaddress.ip_address("169.254.169.254")


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not value or len(value) > 253 or any(not part or len(part) > 63 for part in value.split(".")):
        raise ValueError("Enter a valid domain name")
    if any(not all(char.isalnum() or char == "-" for char in part) or part.startswith("-") or part.endswith("-") for part in value.split(".")):
        raise ValueError("Enter a valid domain name")
    return value


def normalize_scope(kind: str, value: str) -> str:
    if kind in {"ip", "cidr"}:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as error:
            raise ValueError("Enter a valid IP address or CIDR range") from error
        if kind == "ip" and "/" in value:
            raise ValueError("An IP scope must not include a CIDR suffix")
        if kind == "cidr" and "/" not in value:
            raise ValueError("A CIDR scope must include a prefix length")
        return str(network.network_address if kind == "ip" else network)
    if kind in {"domain", "subdomain"}:
        return normalize_domain(value)
    raise ValueError("Unsupported scope type")


def _is_blocked_address(address: ipaddress._BaseAddress) -> bool:
    return bool(address.is_loopback or address.is_private or address.is_link_local or address.is_multicast or address == BLOCKED_METADATA)


def normalize_expiry(value: str) -> str:
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc).isoformat()


def _scope_expired(scope: dict) -> bool:
    expires = scope.get("expires_at")
    if not expires:
        return False
    try:
        return datetime.fromisoformat(normalize_expiry(expires)) <= datetime.now(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return True


def _matches(scope: dict, target: str) -> bool:
    value = scope["value"]
    kind = scope["kind"]
    try:
        target_network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        target_domain = normalize_domain(target)
        if kind not in {"domain", "subdomain"}:
            return False
        return target_domain == value or (bool(scope.get("include_subdomains")) and target_domain.endswith("." + value))
    if kind == "ip":
        return target_network.num_addresses == 1 and target_network.network_address == ipaddress.ip_address(value)
    if kind == "cidr":
        allowed = ipaddress.ip_network(value, strict=False)
        return target_network.version == allowed.version and target_network.subnet_of(allowed)
    return False


def _excluded(scope: dict, item: dict, target: str) -> bool:
    kind = item.get("kind", scope["kind"])
    value = normalize_scope(kind, item["value"])
    if kind in {"ip", "cidr"}:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False
        excluded = ipaddress.ip_network(value, strict=False)
        return network.version == excluded.version and network.overlaps(excluded)
    return _matches({**scope, "kind": kind, "value": value}, target)


def authorize_target(target: str, scopes: list[dict], *, resolve_dns: bool = True, approved: list[str] | None = None) -> dict:
    target = target.strip()
    candidates = [target]
    target_network = None
    try:
        target_network = ipaddress.ip_network(target, strict=False)
        target_is_blocked = target_network.is_private or target_network.is_loopback or target_network.is_link_local or BLOCKED_METADATA in target_network
        if target_is_blocked and not any(_matches(scope, target) for scope in scopes):
            raise ValueError("Private, loopback, link-local, and metadata targets require explicit scope authorization")
    except ValueError as error:
        if "require explicit" in str(error):
            raise
        if resolve_dns:
            try:
                candidates.extend({item[4][0] for item in socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)})
            except socket.gaierror as dns_error:
                raise ValueError("Target DNS resolution failed") from dns_error
    for scope in scopes:
        if _scope_expired(scope):
            continue
        exclusions = json.loads(scope.get("exclusions") or "[]")
        if any(_excluded(scope, item, address) for item in exclusions for address in candidates):
            continue
        if not _matches(scope, target):
            continue
        if target_network is not None and target_network.num_addresses > int(scope.get("max_targets") or 1):
            raise ValueError("Target exceeds the authorized scope target-count limit")
        if ((target_network is not None and (target_network.is_private or target_network.is_loopback or target_network.is_link_local or BLOCKED_METADATA in target_network)) or any(_is_blocked_address(ipaddress.ip_address(address)) for address in candidates if _looks_like_ip(address))) and not scope.get("allow_private"):
            raise ValueError("Resolved target includes a private or link-local address and the scope does not explicitly allow it")
        if target_network is not None and not scope.get("allow_private"):
            if target_network.num_addresses > 65536:
                raise ValueError("Range too large to validate safely")
            if any(_is_blocked_address(address) for address in target_network):
                raise ValueError("Range contains an unapproved private or local address")
        if approved is not None:
            if target_network is None:
                resolved = sorted(set(candidates[1:]))
                if not resolved or len(resolved) > int(scope.get("max_targets") or 1):
                    raise ValueError("Unresolved destination or target count exceeds authorization")
                approved.extend(str(ipaddress.ip_address(ip)) for ip in resolved)
            else:
                approved.append(str(target_network.network_address) if target_network.num_addresses == 1 else str(target_network))
        return scope
    raise ValueError("Target is not covered by an active authorized scope")


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True

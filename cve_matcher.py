from __future__ import annotations

import json
import os
import logging
import time
from contextvars import ContextVar
from datetime import datetime, timezone
from urllib.parse import quote
from urllib.request import Request, urlopen

from vulnerability import severity_from_cvss
import database


lookup_state = ContextVar('lookup_state', default='absent')


def _score(vulnerability: dict) -> float | None:
    metrics = vulnerability.get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return metrics[key][0].get("cvssData", {}).get("baseScore")
    return None


def match_cpe(cpe: str) -> tuple[str | None, float | None]:
    """Return a possible match; a CPE match alone does not prove exploitability."""
    lookup_state.set("absent")
    if not cpe:
        return None, None
    with database.get_connection() as connection:
        cached = connection.execute("SELECT cve_id, cvss, julianday('now')-julianday(fetched_at) AS age FROM cpe_intelligence_cache WHERE cpe = ?", (cpe,)).fetchone()
        if cached and cached["age"] is not None and 0 <= cached["age"] < 1:
            lookup_state.set("cached")
            return cached["cve_id"], cached["cvss"]
    headers = {"User-Agent": "NetGuard/1.0"}
    if api_key := os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = api_key
    request = Request(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName="
        + quote(cpe, safe=""),
        headers=headers,
    )
    try:
        with urlopen(request, timeout=8) as response:
            vulnerabilities = json.load(response)["vulnerabilities"]
            if not isinstance(vulnerabilities, list):
                raise ValueError("Invalid feed")
            ranked = sorted(vulnerabilities, key=lambda item: float(_score(item) or 0), reverse=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        lookup_state.set("stale" if cached else "unavailable")
        logging.warning("NVD lookup unavailable")
        return None, None
    if not ranked:
        return None, None
    lookup_state.set("fresh")
    cve = ranked[0].get("cve", {}).get("id")
    score = _score(ranked[0])
    with database.get_connection() as connection:
        connection.execute("INSERT OR REPLACE INTO cpe_intelligence_cache (cpe, cve_id, cvss, fetched_at) VALUES (?, ?, ?, ?)", (cpe, cve, score, datetime.now(timezone.utc).isoformat(timespec="seconds")))
    return cve, score


def enrich_findings(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    deadline = time.monotonic() + 24
    results = {}
    for finding in findings:
        cpe = str(finding.get("cpe") or "")
        if not cpe:
            continue
        if cpe not in results:
            if time.monotonic() >= deadline:
                results[cpe] = (None, None, "unavailable")
            else:
                lookup_state.set("absent")
                results[cpe] = (*match_cpe(cpe), lookup_state.get())
        cve_id, cvss, state = results[cpe]
        if state in {"unavailable", "stale"}:
            finding["evidence"] = f"{finding.get('evidence', '')} [NVD {state}]"
        if not cve_id:
            continue
        if finding.get("cve_id"):
            if finding["cve_id"] == cve_id and finding.get("cvss") is None:
                finding["cvss"] = cvss
                finding["severity"] = severity_from_cvss(cvss)
            continue
        if finding.get("confidence") != "confirmed" and finding.get("cvss") is None:
            finding["cve_id"], finding["cvss"] = cve_id, cvss
            finding["severity"] = severity_from_cvss(cvss)
            finding["confidence"] = "possible"
            finding["match_source"] = "NVD CPE match"
            finding["title"] = f"Possible {finding['title']} ({cve_id})"
            finding["description"] = (
                "The detected CPE matches an NVD record; confirm the exact installed version and configuration before treating this as exploitable."
            )
            finding["impact"] = (
                "If the version and configuration are affected, the CVE may allow the impact described in the NVD advisory."
            )
            finding["recommendation"] = (
                "Verify the exact package version, read the NVD advisory, and patch or mitigate if applicability is confirmed."
            )
    return findings

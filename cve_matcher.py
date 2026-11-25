from __future__ import annotations

import json
import os
from urllib.parse import quote
from urllib.request import Request, urlopen

from vulnerability import severity_from_cvss


def _score(vulnerability: dict) -> float | None:
    metrics = vulnerability.get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return metrics[key][0].get("cvssData", {}).get("baseScore")
    return None


def match_cpe(cpe: str) -> tuple[str | None, float | None]:
    """Return a possible match; a CPE match alone does not prove exploitability."""
    if not cpe:
        return None, None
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
            vulnerabilities = json.load(response).get("vulnerabilities", [])
    except Exception:
        return None, None
    ranked = sorted(vulnerabilities, key=lambda item: _score(item) or 0, reverse=True)
    if not ranked:
        return None, None
    cve = ranked[0].get("cve", {}).get("id")
    return cve, _score(ranked[0])


def enrich_findings(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    for finding in findings:
        cve_id, cvss = match_cpe(str(finding.get("cpe", "")))
        if not cve_id:
            continue
        if finding.get("confidence") != "confirmed":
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
        elif not finding.get("cvss"):
            finding["cvss"] = cvss
    return findings

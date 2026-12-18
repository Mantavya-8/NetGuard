from __future__ import annotations

import json
from contextlib import nullcontext
import os
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote
from urllib.request import Request, urlopen

import database
from vulnerability import cvss_metric


DEFAULT_WEIGHTS = {"cvss": 35.0, "epss": 25.0, "criticality": 20.0, "kev": 15.0, "exposure": 5.0}
MODEL_VERSION = "netguard-risk-v1"


@dataclass(frozen=True)
class RiskInputs:
    cvss: float | None = None
    epss: float | None = None
    asset_criticality: int | None = None
    kev: bool | None = None
    internet_exposed: bool | None = None


def _normalized(inputs: RiskInputs) -> dict[str, float | None]:
    return {
        "cvss": None if inputs.cvss is None else max(0.0, min(float(inputs.cvss) / 10.0, 1.0)),
        "epss": None if inputs.epss is None else max(0.0, min(float(inputs.epss), 1.0)),
        "criticality": None if inputs.asset_criticality is None else max(0.0, min((int(inputs.asset_criticality) - 1) / 4.0, 1.0)),
        "kev": None if inputs.kev is None else float(bool(inputs.kev)),
        "exposure": None if inputs.internet_exposed is None else float(bool(inputs.internet_exposed)),
    }


def score_risk(inputs: RiskInputs, weights: dict[str, float] | None = None) -> dict[str, object]:
    selected = weights or DEFAULT_WEIGHTS
    values = _normalized(inputs)
    available_weight = sum(selected[key] for key, value in values.items() if value is not None)
    if available_weight <= 0:
        return {"score": None, "severity": "unknown", "model_version": MODEL_VERSION, "breakdown": {key: {"available": False, "weight": selected[key], "normalized": None, "contribution": None} for key in selected}}
    contributions: dict[str, dict[str, object]] = {}
    total = 0.0
    for key, weight in selected.items():
        value = values[key]
        contribution = None if value is None else (weight * float(value) / available_weight * 100.0)
        if contribution is not None:
            total += contribution
        contributions[key] = {"available": value is not None, "weight": weight, "normalized": value, "contribution": contribution}
    score = round(total, 2)
    return {"score": score, "severity": score_to_risk_level(score), "model_version": MODEL_VERSION, "breakdown": contributions}


def score_to_risk_level(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def persist_risk_assessment(finding_record_id: int | None, finding_id: int | None, inputs: RiskInputs, *, transaction=None) -> dict[str, object]:
    result = score_risk(inputs)
    if result["score"] is not None:
        with (nullcontext(transaction) if transaction is not None else database.get_connection()) as connection:
            connection.execute("INSERT INTO risk_assessments (finding_record_id, finding_id, score, severity, model_version, breakdown) VALUES (?, ?, ?, ?, ?, ?)", (finding_record_id, finding_id, result["score"], result["severity"], result["model_version"], json.dumps(result["breakdown"])))
    return result


def _json_request(url: str, headers: dict[str, str] | None = None, retries: int = 2) -> dict:
    request = Request(url, headers=headers or {"User-Agent": "NetGuard/2.0"})
    for attempt in range(retries + 1):
        try:
            with urlopen(request, timeout=8) as response:
                data = json.load(response)
                if not isinstance(data, dict):
                    raise ValueError("Unexpected feed")
                return data
        except (OSError, ValueError, TypeError):
            if attempt == retries:
                logging.warning("Intelligence service unavailable after %d attempts", attempt + 1)
                return {}
            time.sleep(0.25 * (2**attempt))
    return {}


def refresh_cve(cve_id: str) -> dict[str, object] | None:
    cve_id = cve_id.upper().strip()
    if not cve_id:
        return None
    headers = {"User-Agent": "NetGuard/2.0"}
    if key := os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = key
    payload = _json_request(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve_id)}", headers)
    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
        return None
    vulnerability = entries[0].get("cve")
    if not isinstance(vulnerability, dict) or vulnerability.get("id") != cve_id:
        return None
    cvss_data = cvss_metric(vulnerability.get("metrics"))
    descriptions = [row for row in (vulnerability.get("descriptions") or []) if isinstance(row, dict)]
    description = next((item.get("value") for item in descriptions if item.get("lang") == "en"), "")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = {"cve_id": cve_id, "description": description, "cvss": cvss_data.get("baseScore"), "cvss_vector": cvss_data.get("vectorString"), "cwe": ",".join(item.get("value", "") for weakness in (vulnerability.get("weaknesses") or []) if isinstance(weakness, dict) for item in (weakness.get("description") or []) if isinstance(item, dict) and isinstance(item.get("value"), str)), "affected_products": [], "references": [item.get("url") for item in (vulnerability.get("references") or []) if isinstance(item, dict) and item.get("url")], "published_at": vulnerability.get("published"), "modified_at": vulnerability.get("lastModified"), "fetched_at": now}
    with database.get_connection() as connection:
        connection.execute("INSERT OR REPLACE INTO cve_intelligence (cve_id, description, cvss, cvss_vector, cwe, affected_products, references_json, published_at, modified_at, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (result["cve_id"], result["description"], result["cvss"], result["cvss_vector"], result["cwe"], "[]", json.dumps(result["references"]), result["published_at"], result["modified_at"], now))
    return result


def refresh_epss(cve_id: str) -> dict[str, object] | None:
    payload = _json_request(f"https://api.first.org/data/v1/epss?cve={quote(cve_id.upper())}")
    entries = payload.get("data")
    item = entries[0] if isinstance(entries, list) and entries else None
    if not isinstance(item, dict) or item.get("cve") != cve_id.upper():
        return None
    try:
        score, percentile = float(item["epss"]), float(item["percentile"])
        if not (0 <= score <= 1 and 0 <= percentile <= 1):
            raise ValueError("Invalid probabilities")
    except (KeyError, ValueError, TypeError):
        logging.warning("EPSS data unavailable")
        return None
    result = {"cve_id": cve_id.upper(), "score": score, "percentile": percentile, "score_date": item.get("date"), "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    with database.get_connection() as connection:
        connection.execute("INSERT OR REPLACE INTO epss_intelligence (cve_id, score, percentile, score_date, fetched_at) VALUES (?, ?, ?, ?, ?)", tuple(result.values()))
    return result


def refresh_kev_catalog() -> int:
    payload = _json_request("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    vulnerabilities = payload.get("vulnerabilities") or []
    fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    count = 0
    with database.get_connection() as connection:
        for item in vulnerabilities:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID", "")).upper()
            if not cve_id:
                continue
            connection.execute("INSERT OR REPLACE INTO kev_intelligence (cve_id, date_added, required_action, due_date, ransomware_use, fetched_at) VALUES (?, ?, ?, ?, ?, ?)", (cve_id, item.get("dateAdded"), item.get("requiredAction"), item.get("dueDate"), item.get("knownRansomwareCampaignUse"), fetched_at))
            count += 1
    return count


def cached_intelligence(cve_id: str) -> tuple[float | None, bool | None]:
    with database.get_connection() as connection:
        epss = connection.execute("SELECT score FROM epss_intelligence WHERE cve_id = ?", (cve_id.upper(),)).fetchone()
        kev = connection.execute("SELECT 1 FROM kev_intelligence WHERE cve_id = ?", (cve_id.upper(),)).fetchone()
    return (float(epss[0]) if epss else None, bool(kev) if kev is not None else None)

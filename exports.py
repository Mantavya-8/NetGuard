from __future__ import annotations

import csv
import io
import json
from typing import Any


def safe_csv_value(value: Any) -> str:
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n\v\f\ufeff\u00a0").lstrip()
    unsafe = text.startswith(("\t", "\r", "\n")) or stripped.startswith(("=", "+", "-", "@"))
    return "'" + text if unsafe else text


def findings_csv(findings: list[dict[str, Any]]) -> str:
    output = io.StringIO(newline="")
    fields = ["id", "host", "port", "protocol", "service", "title", "severity", "confidence", "cve_id", "cvss", "evidence", "recommendation"]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for finding in findings:
        writer.writerow({field: safe_csv_value(finding.get(field)) for field in fields})
    return output.getvalue()


def findings_json(findings: list[dict[str, Any]]) -> str:
    return json.dumps(findings, indent=2, default=str)

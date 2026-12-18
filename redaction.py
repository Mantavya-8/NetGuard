"""Remove credential-bearing fields from shared assessment data."""
import re
from urllib.parse import urlsplit


def origin(url: str) -> str:
    try:
        parsed = urlsplit(url)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            host = parsed.hostname
            if ":" in host:
                host = f"[{host}]"
            return f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
    except ValueError:
        pass
    return "[redacted URL]"


def redact(value: str) -> str:
    value = re.sub(r"(?i)https?://\S+", lambda match: origin(match[0]), value)
    return re.sub(
        r"(?i)\b((?:set-)?cookie|(?:proxy-)?authorization|(?:x-)?api[-_]?key|"
        r"(?:access[_-]?)?token|password|secret)\s*[:=][^\r\n]*",
        r"\1: [redacted]", value,
    )


def safe_finding(row: dict) -> dict:
    return {key: redact(value) if key in {"evidence", "description", "impact", "recommendation"}
            and isinstance(value, str) else value for key, value in row.items()}

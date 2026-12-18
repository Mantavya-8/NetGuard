# API documentation

Authenticated APIs use the existing session and CSRF protections.

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Local health status |
| `GET /api/scan-queue` | Administrator/analyst queue view |
| `POST /api/scans/<id>/cancel` | Cancel an owned or administrator-visible scan |
| `GET /api/assets` | Searchable asset inventory |
| `GET /api/vulnerabilities` | Finding lifecycle records |
| `POST /api/vulnerabilities/<id>/status` | Validated lifecycle transition |
| `GET /api/scans/<first>/comparison/<second>` | Scan comparison |
| `GET /api/scans/<id>/export.csv` | Formula-safe CSV findings export |
| `GET /api/scans/<id>/export.json` | JSON findings export |
| `POST /api/assess-url` | Authorized HTTP/TLS assessment |
| `GET/POST /api/schedules` | Persistent scheduled scans |
| `GET /api/notifications` | In-app notifications |
| `GET /api/audit` | Administrator-only audit records |
| `GET /api/remediation/metrics` | SLA/remediation metrics |
| `GET /scopes` | Administrator scope and analyst-grant management page |
| `POST /scopes/<id>/grants` | Grant an administrator-owned scope to a security analyst |
| `POST /scopes/<id>/grants/<analyst_id>/revoke` | Revoke an analyst scope grant |

Scope grants preserve the original scope owner and all scope limits. Analysts
can queue only scans covered by their active grants; the worker checks the grant
again before execution so revoked, expired, excluded, or out-of-port work is
rejected. Viewers cannot receive or use assessment scope grants.

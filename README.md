# NetGuard

NetGuard is a Windows-first vulnerability management workspace for authorized assessments. It turns service inventory and scan evidence into prioritized findings, remediation tasks, and reports.

[![NetGuard CI](https://github.com/Mantavya-8/NetGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mantavya-8/NetGuard/actions/workflows/ci.yml)

[Download v2.1.0](https://github.com/Mantavya-8/NetGuard/releases/tag/v2.1.0) · [Sample report](examples/sample_vulnerability_report.json) · [Windows setup](docs/INSTALLATION_WINDOWS.md)

## Local demo

Run `docker compose up --build` from the repository root, then open [the NetGuard demo](http://127.0.0.1:5050). Sign in with one of these fictional accounts using the password `NetGuard-demo-only`.

| Username | View |
| --- | --- |
| `demo-viewer` | Dashboard, assets, findings, risk, and remediation |
| `demo-analyst` | Analyst navigation |
| `demo-admin` | Administrator navigation and all synthetic records |

The demo uses a separate SQLite database with 36 fictional assessments across nine TEST-NET hosts. Assessment and administrative changes are disabled in demo mode. You can also run `python demo_app.py` after installing the dependencies to start the same demo without Docker.

## Demo

![NetGuard demo showing the dashboard, asset inventory, findings, and remediation workspace](docs/screenshots/demo.gif)

This animated walkthrough tours the updated teal interface across the dashboard, asset inventory, findings, risk scoring, and remediation. It uses the read-only fictional demo dataset.

## What I built

- A Flask and SQLite workspace that connects asset inventory, findings, risk scoring, remediation, and audit history.
- Role-based access and authorized scope checks, plus a persistent job queue with progress, cancellation, retry, and recovery.
- PDF, CSV, and JSON reporting for sharing assessment evidence and tracking follow-up.

## Screenshots

The updated teal interface below uses the read-only fictional demo dataset.

[![Security dashboard](docs/screenshots/teal-ui/dashboard.png)](docs/screenshots/teal-ui/dashboard.png)

| Asset inventory | Finding lifecycle |
| --- | --- |
| [![Asset inventory](docs/screenshots/teal-ui/assets.png)](docs/screenshots/teal-ui/assets.png) | [![Finding lifecycle](docs/screenshots/teal-ui/findings.png)](docs/screenshots/teal-ui/findings.png) |
| Risk scoring | Remediation and SLAs |
| [![Risk scoring](docs/screenshots/teal-ui/risk.png)](docs/screenshots/teal-ui/risk.png) | [![Remediation and SLAs](docs/screenshots/teal-ui/remediation.png)](docs/screenshots/teal-ui/remediation.png) |

[More screenshots](docs/screenshots)

## Architecture

```mermaid
flowchart LR
  UI["Browser workspace"] --> App["Flask application"]
  App --> Controls["Authentication, RBAC, CSRF, scope"]
  Controls --> Queue["Persistent job queue"]
  Queue <--> DB[("SQLite")]
  Worker["Single background worker"] --> Queue
  Worker --> Engine["Nmap and HTTP/TLS checks"]
  Worker --> DB
  Controls --> DB
  DB --> Reports["Finding views and PDF / CSV / JSON exports"]
```

[Architecture notes](docs/ARCHITECTURE.md) · [Database schema](docs/DATABASE_SCHEMA.md)

## Security testing results

The v2.1.0 release report records **36 passing tests**, a successful clean Windows installation, and a dependency audit with zero known vulnerabilities at the time of the release check. A browser smoke test recorded HTTP 403 for an analyst attempting to open the administrator audit view. CI runs on Windows with Python 3.12 and 3.13. The suite uses temporary databases and mocked operations and omits live scans.

[Release test report](docs/TEST_REPORT.md) · [Security controls](docs/SECURITY_CONTROLS.md) · [v2.1.0 CI run](https://github.com/Mantavya-8/NetGuard/actions/runs/45820122897)

```powershell
python -m pip install -r requirements.txt
python -m pytest -q
```

## Known limitations

- The default deployment uses one local worker and one scheduler. Login throttling is process-local.
- Version-based vulnerability matches require analyst confirmation.
- Optional NVD, EPSS, and KEV data may be unavailable offline. TLS results depend on the local trust store and runtime.

[Full limitations](docs/KNOWN_LIMITATIONS.md) · [User guide](docs/USER_GUIDE.md) · [Security policy](SECURITY.md)

Only scan systems you own or have explicit authorization to assess.

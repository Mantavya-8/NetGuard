# NetGuard 2.1

NetGuard is a lightweight Flask/SQLite network vulnerability management platform for authorized lab and enterprise assessments. It combines Nmap service detection, a durable single-worker scan queue, asset inventory, vulnerability lifecycle tracking, explainable risk scoring, safe HTTP/TLS assessment, scheduling, audit history, notifications, remediation/SLA tracking, and PDF/CSV/JSON exports.

NetGuard 2.1 is an additive hardening and portfolio-readiness release. Existing scans, users, findings, imports, reports, and SQLite records remain readable. The custom NetGuard Risk Score is a prioritization aid, not an official severity standard.

## Features

- Role-based Administrator, Security Analyst, and Viewer access.
- Explicit authorized scopes with expiry, exclusions, private/lab opt-in, approved ports, and target limits.
- Persistent queue with progress, cancellation, bounded retries, stale-job recovery, and Windows process-group termination.
- Role-aware workspace at `/workspace/assets`, `/workspace/vulnerabilities`, `/workspace/queue`, `/workspace/schedules`, `/workspace/comparison`, `/workspace/risk`, `/workspace/notifications`, `/workspace/audit`, and `/workspace/remediation`.
- Stable asset identities, evidence, finding fingerprints, status transitions, scan comparison, risk intelligence, audit events, notifications, remediation tasks, and SLA metrics.
- PDF, CSV, and JSON scan exports with access checks and formula-injection protection.
- Windows Waitress startup, backup script, CI workflow, Mermaid architecture/database diagrams, and sanitized sample report.

## Technology stack

Python 3.12–3.15, Flask, SQLite, Nmap, ReportLab, defusedxml, vanilla HTML/CSS/JavaScript, Waitress, and Pytest. The default deployment uses one bounded worker for a small Windows laptop and does not require a separate message broker or database server.

## Architecture

```mermaid
flowchart LR
  Browser --> Flask[Flask UI and APIs]
  Flask --> Security[CSRF, sessions, RBAC, scope checks]
  Flask --> SQLite[(SQLite)]
  Flask --> Queue[Persistent queue]
  Queue --> Worker[Single bounded worker]
  Worker --> Nmap[Nmap process group]
  Worker --> Records[Assets, findings, risk, reports]
```

The source Mermaid diagrams are [architecture.mmd](docs/architecture.mmd) and [database-erd.mmd](docs/database-erd.mmd).

## Windows setup

1. Open PowerShell in the project directory.
2. Install dependencies: `python -m pip install -r requirements.txt`.
3. Copy `.env.example` to `.env`; set a random `NETGUARD_SECRET_KEY` with at least 32 characters for production.
4. Ensure the bundled or PATH `nmap.exe` is available.
5. Run `./start_netguard.ps1` or `python run_server.py`.
6. Open `http://127.0.0.1:5000/setup`, create the first administrator, then create an authorized scope at `/scopes` before scanning.

For an existing database upgrade, stop the application, create a backup with `./backup_db.ps1`, then run the explicit historical inventory migration only when required:

```powershell
python migrate_inventory.py
```

## Testing

```powershell
python -m compileall -q .
python -m pytest -q
```

The test suite uses mocked local fixtures and does not perform external network scans. The verified release result is recorded in [FINAL_AUDIT_REPORT.md](docs/FINAL_AUDIT_REPORT.md) and [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md).

## Documentation

- [Windows installation](docs/INSTALLATION_WINDOWS.md)
- [User guide](docs/USER_GUIDE.md)
- [API documentation](docs/API_DOCUMENTATION.md)
- [Architecture](docs/ARCHITECTURE.md) and [architecture diagram](docs/architecture.mmd)
- [Database schema](docs/DATABASE_SCHEMA.md) and [database ERD](docs/database-erd.mmd)
- [Security controls](docs/SECURITY_CONTROLS.md), [security policy](SECURITY.md), and [known limitations](docs/KNOWN_LIMITATIONS.md)
- [Final audit](docs/FINAL_AUDIT_REPORT.md), [performance report](docs/PERFORMANCE_REPORT.md), and [release checklist](docs/RELEASE_CHECKLIST.md)
- [Sanitized sample report](examples/sample_vulnerability_report.json)
- [MIT License](LICENSE)
- [Third-party notices](docs/THIRD_PARTY_NOTICES.md)

The public release archive is named `NetGuard-v2.1.0-GitHub.zip`.

## Screenshots

![NetGuard dashboard](docs/screenshots/dashboard.png)

![NetGuard asset workspace](docs/screenshots/assets-workspace.png)

![NetGuard vulnerability lifecycle](docs/screenshots/vulnerabilities-workspace.png)

![NetGuard scan queue](docs/screenshots/scan-queue-workspace.png)

![NetGuard risk scoring](docs/screenshots/risk-workspace.png)

![NetGuard scan comparison](docs/screenshots/comparison-workspace.png)

![NetGuard remediation and SLA tracking](docs/screenshots/remediation-workspace.png)

![NetGuard schedules](docs/screenshots/schedules-workspace.png)

![NetGuard notifications](docs/screenshots/notifications-workspace.png)

![NetGuard audit log](docs/screenshots/audit-workspace.png)

These screenshots use fictional TEST-NET documentation-space data and a disposable `demo_admin` account. They contain no deployment accounts, private paths, credentials, or real scan targets.

Only scan systems that you own or have explicit permission to assess. NetGuard is not a security certification and does not replace authorization, change control, or a professional penetration test.

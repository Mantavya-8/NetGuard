# NetGuard 2.1 development progress

Last updated: 2026-11-26

## Completed

- Audited the implementation against [UPGRADE_PLAN.md](docs/UPGRADE_PLAN.md), including source, routes, templates, schema, tests, launch scripts, and release files.
- Preserved the existing database and added only additive schema changes, including owner-scoped asset visibility and schema version 10.
- Completed the role-aware frontend workspace for assets, vulnerability lifecycle, queue/cancel/retry, schedules, scan comparison, risk, notifications, audit, remediation/SLA tracking, and report exports.
- Hardened object authorization, CSRF headers for browser API actions, approved URL ports, Windows process cancellation, worker exception handling, and explicit inventory migration.
- Added CI, architecture/database diagrams, a sanitized fictional report, final audit, performance report, and release checklist.

## Verification

- `python -m compileall -q .`: passed.
- `python -m pytest -q`: 36 passed after the NetGuard 2.1 additions.
- No external or unauthorized network scans were run.
- Existing live records were preserved; the pre-change database backup remains under the ignored `instance/backups/` directory.

## Remaining operational checks

- Run the browser workflow on the deployment laptop and attach real screenshots if desired for a portfolio presentation.
- Exercise Nmap cancellation and any optional threat-intelligence/SMTP integrations in an explicitly authorized local lab.
- Set a production secret, review scopes, and confirm the backup/restore procedure before deployment.

## Release files

- [FINAL_AUDIT_REPORT.md](docs/FINAL_AUDIT_REPORT.md)
- [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md)
- [RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)
- [CHANGELOG.md](CHANGELOG.md)

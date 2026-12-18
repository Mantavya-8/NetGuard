# Changelog

## Unreleased

- Added administrator controls to grant and revoke administrator-owned assessment scopes for security analysts without changing scope ownership. Scan authorization and worker execution both enforce current grants, exclusions, expiry, and approved ports.

## 2.1.0 — 2026-11-26

- Added a role-aware frontend workspace for inventory, vulnerability lifecycle, queue controls, schedules, scan comparison, risk, notifications, audit, remediation, and SLA metrics.
- Added CSV and JSON links beside the existing PDF report download.
- Added failed/cancelled scan retry while preserving the original scan record.
- Added object-level ownership checks for assets, findings, risk views, and remediation operations.
- Added approved-port enforcement to authorized URL assessment.
- Added Windows process-group-aware Nmap cancellation and worker exception handling.
- Removed automatic historical inventory backfill from every application import; added explicit `migrate_inventory.py`.
- Added CI, architecture/database diagrams, sanitized sample report, final audit, performance, and release documentation.
- Added `.env.example`, MIT licensing with third-party notices, public-release exclusions, sanitized portfolio screenshots, and a clean release archive.
- Updated the pytest constraint to the audited fixed 9.0.3+ range; the final clean-release dependency audit reports no known vulnerabilities.
- Preserved all existing application and database records.

## 2.0.0

- Added persistent scan jobs, asset inventory, finding lifecycle, risk intelligence, HTTP/TLS assessment, schedules, exports, audit, notifications, remediation, and Windows deployment foundations.

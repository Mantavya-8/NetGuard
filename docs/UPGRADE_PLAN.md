# NetGuard 2.0 upgrade plan

This plan deliberately preserves the current Flask/SQLite/Nmap vertical slice and adds capabilities in reversible increments. Every milestone must keep existing scans, users, findings, imports, and reports readable.

## Milestone 1 — Baseline and security foundation

Complexity: high.
Status: complete; awaiting approval before Milestone 2.

Deliverables:

- Application configuration with validated environment settings and production-safe defaults.
- CSRF protection for state-changing browser routes and POST-only logout.
- First-run administrator setup; disable public registration by default.
- Role model groundwork and route authorization hooks.
- Authorized scope records with target/IP/CIDR/domain validation, expiry, exclusions, and resource limits.
- Safe redirect validation, upload limits, unique temporary filenames, cleanup guarantees, and parser hardening policy.
- Focused tests for authentication, CSRF, scope validation, SSRF/private-address handling, command-injection resistance, and upload isolation.
- Backup and restore procedure documented before schema changes.

Compatibility/migration risk: medium. Additive user role/scope tables and nullable scan ownership fields should preserve current rows. Existing users should receive a controlled administrator role only through an explicit migration policy.

## Milestone 2 — Persistent scan jobs and database migrations

Complexity: high. Status: implemented in the current codebase; remaining operational limitations are recorded in `docs/MILESTONE_2_REPORT.md`.

- Replace process-local execution with a bounded persistent job queue suitable for Windows.
- Add queued/running/completed/failed/cancelled/partially-completed states, cancellation markers, retries, timeouts, and restart recovery.
- Move schema creation/alteration into versioned migrations.
- Add scan ownership, profile metadata, execution logs, and indexes.
- Keep the existing scanner functions behind a service adapter.

Risk: medium/high because concurrency and recovery affect active scans. Roll out with a single worker by default and retain a compatibility path for old scan rows.

## Milestone 3 — Assets and evidence

Complexity: high.

- Add stable asset identities, addresses, domains, services, owners, criticality, exposure, and tags.
- Import existing hosts/services into assets without treating an IP as permanent identity.
- Add structured observations and redacted evidence storage.
- Add paginated asset and scan views.

## Milestone 4 — Findings lifecycle and comparison

Complexity: high.

- Add finding fingerprints, persistent findings, observations, status history, assignments, remediation deadlines, and valid transitions.
- Preserve existing scan findings as historical observations.
- Add compatible scan comparison and verification workflows.
- Reopen findings only on reliable recurrence evidence; do not infer fixed from absence alone.

## Milestone 5 — Risk intelligence and prioritization

Complexity: medium/high; external API behavior adds operational risk.

- Add cached NVD data with backoff and API-key support.
- Add EPSS and CISA KEV adapters with timestamps and graceful failure.
- Add versioned, explainable NetGuard risk scoring with unknown-value handling and configurable weights.
- Add focused unit tests for score contributions and missing-data cases.

## Milestone 6 — HTTP, TLS, and network assessment improvements

Complexity: high.

- Preserve safe Nmap profiles and XML parsing.
- Add authorized DNS/HTTP redirect checks with rebinding protections.
- Add TLS certificate/protocol/trust checks within clearly documented local-library limits.
- Add header, cookie, CORS, and server-disclosure checks with context-aware severities.

## Milestone 7 — Scheduling, dashboard, and reporting

Complexity: high.

- Add persisted schedules with single-instance execution and authorization revalidation.
- Expand dashboard metrics from actual normalized records with pagination/filtering.
- Preserve current PDF format and add authorized CSV/JSON exports with formula-injection protection.
- Add report access checks and assessment limitations.

## Milestone 8 — RBAC, audit, notifications, and SLA management

Complexity: high.

- Complete Administrator/Security Analyst/Viewer permissions at routes, APIs, and query boundaries.
- Add immutable audit events and in-app notifications.
- Add remediation ownership, due dates, SLA metrics, and re-open rates.

## Milestone 9 — Verification, performance, and release documentation

Complexity: medium/high.

- Run the complete automated suite with mocked external services and controlled local lab fixtures only.
- Measure bounded scan and report behavior on the target Windows hardware where practical.
- Add CI, Waitress startup, Windows setup/start scripts, security documentation, threat model, architecture/schema/API/user/deployment docs, and known limitations.
- Generate example reports only from authorized test fixtures.

## Change controls

Before each milestone: inspect affected code and tests, state files and compatibility risks, and create a database backup if schema/data changes are involved. After each milestone: run focused tests, inspect failures, update `DEVELOPMENT_PROGRESS.md`, and avoid reverting unrelated work.

## Rollback strategy

For code-only changes, use the Git commit immediately before the milestone. For schema changes, stop the application, preserve the current database, restore the pre-migration backup, and disable the new feature flag/configuration. No migration should drop or rewrite legacy tables until a later release has a verified export and restore path.

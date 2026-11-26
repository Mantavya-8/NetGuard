# NetGuard 2.0 project audit (historical baseline)

> This file records the pre-upgrade audit. Its “Not implemented” and architecture sections describe the 2026-11-25 baseline, not the current release. Use [FINAL_AUDIT_REPORT.md](FINAL_AUDIT_REPORT.md) for NetGuard 2.1 acceptance evidence.

Audit date: 2026-11-25
Scope: `netguard/network-vulnerability-scanner` application source, templates, static assets, requirements, Git metadata, and the existing SQLite deployment files.

## Executive summary

The current product is a compact Flask network scanner, not yet a vulnerability-management platform. It already has a useful vertical slice: user login, first-run setup, quick/deep Nmap scans, a socket fallback, NVD CPE enrichment, Nessus/OpenVAS XML import, scan progress polling, scan history, and PDF output. The implementation is small enough to evolve incrementally and the current database is SQLite with only three tables.

The most urgent work is security and execution safety: enforce an explicit authorized-scope model, close account-registration and CSRF gaps, validate redirect behavior, prevent cross-user scan/report access, replace the in-process executor with a persistent bounded job model, and make uploads safe and isolated. These changes should precede richer dashboard and lifecycle features.

## Existing architecture

```text
Browser
  -> app.py (Flask routes, session checks, templates)
       -> database.py (sqlite3 connections and inline schema upgrades)
       -> scanner.py (target validation, Nmap/socket execution)
            -> vulnerability.py (Nmap XML and evidence parsing)
            -> cve_matcher.py (NVD request per CPE)
       -> importers.py (Nessus/OpenVAS XML)
       -> report_generator.py (ReportLab PDF)
```

The application is a module-level Flask app. `init_db()` runs during import, and a process-local `ThreadPoolExecutor(max_workers=2)` runs scans after the HTTP request returns. There is no application factory, blueprint boundary, ORM, migration tool, scheduler, worker process, or API schema layer.

## Feature inventory

Implemented:

- First-run account creation at `/setup`.
- Username/password login using Werkzeug password hashes.
- Open registration at `/register`.
- Session-based authentication decorator for the main application routes.
- Quick and deep scan modes.
- IPv4/IPv6-ish host and CIDR parsing through `ipaddress`, plus hostname shape validation.
- Nmap discovery and service detection using argument lists without shell execution.
- Optional Nmap `vuln` script pass for open ports.
- TCP socket fallback over a fixed common-port list when Nmap is unavailable or returns no findings.
- Structured Nmap XML parsing and conservative evidence/confidence labels.
- NVD CPE lookup with optional `NVD_API_KEY` and an eight-second request timeout.
- Nessus/OpenVAS XML import.
- SQLite scan, finding, and user persistence.
- Basic scan progress states and browser polling via `/api/scans/<id>`.
- Scan history and basic severity/CVE/host dashboard metrics.
- ReportLab PDF report generation.
- Escaping of finding text before placing it in ReportLab paragraphs.

Not implemented:

- Roles, permissions, per-user ownership, or backend authorization boundaries.
- Explicit authorized scopes, scope expiry, exclusions, port allowlists, or target authorization checks.
- Persistent scan queue, cancellation, retries, recovery, duplicate-job prevention, or worker supervision.
- Asset inventory and stable asset identity.
- Persistent vulnerability fingerprints, finding lifecycle, observations, verification, or scan comparison.
- EPSS, CISA KEV, cached NVD intelligence, and explainable NetGuard risk scoring.
- Dedicated HTTP, TLS, redirect, header, cookie, and DNS-rebinding assessment modules.
- Scheduling, notifications, audit logging, remediation tasks, and SLA management.
- CSRF protection, login throttling, password reset/recovery, or secure registration policy.
- REST input schemas, API rate limiting, consistent error responses, or API documentation.
- Automated tests, migrations, CI, production Waitress startup, and Windows deployment scripts.
- CSV/JSON/export protection, report authorization, pagination, global search, or advanced filtering.

## Security assessment

### High priority findings

1. **Unauthorized scanning is possible.** `validate_target()` only checks syntax and blocks a few shell metacharacters; it does not require a target to belong to an approved scope, does not enforce port/rate/count limits, and does not block private, loopback, link-local, or metadata destinations unless explicitly authorized. This is the central safety gap for a scanner.
2. **Open registration grants scan access.** Any visitor can create an account at `/register`, and every authenticated user can scan, import reports, view scan results, and download reports. There are no roles or ownership checks.
3. **No CSRF protection.** State-changing POST routes (`/setup`, `/login`, `/register`, `/scan`, `/import`) accept browser form submissions without CSRF tokens. `/logout` is GET and therefore also state-changing.
4. **Cross-user object access is unrestricted.** Scan IDs are sequential and `/results/<id>`, `/api/scans/<id>`, and `/reports/<id>` only check authentication, not ownership or scope authorization.
5. **Upload handling is unsafe for concurrent requests.** Every import writes to the same predictable `instance/uploaded-report.xml`, so requests can overwrite or parse each other’s files. There is no size limit, extension/content validation, safe temporary-file lifecycle, parser hardening policy, or guaranteed cleanup on parse failure.
6. **Background execution is not durable.** The process-local executor loses queued/running work on restart and can run two scans concurrently despite the stated low-resource target. There is no cancellation, timeout around the whole job, retry policy, or recovery state.

### Medium priority findings

- The fallback accepts arbitrary hostnames and makes outbound socket connections without DNS-result scope validation; redirect and rebinding protections do not exist.
- NVD enrichment performs one uncached request per CPE, catches all exceptions, has no retry/backoff or rate-limit handling, and makes no distinction between missing intelligence and score zero.
- `update_scan()` builds SQL column assignments from caller-provided keyword names. Current internal callers use constants, but this should be constrained to an allowlist before the database layer is exposed to broader services.
- Schema upgrades are ad hoc `ALTER TABLE` operations at startup and are not versioned, transactional migrations. Existing data preservation is not documented or verified.
- Exception text from scan failures is stored and rendered without a defined redaction policy; evidence and imported XML are not redacted for credentials, tokens, cookies, or other secrets.
- The login flow accepts an unvalidated `next` query parameter and should only redirect to a local path.
- No login-attempt throttling, audit trail, security headers, or production secret-key validation exists. A random key fallback invalidates sessions after restart and can hide misconfiguration.
- Reports are written to a predictable shared directory and returned without an explicit authorization model or cache/download policy.

### Positive controls already present

- Nmap is invoked with a list of arguments and `shell=False` by default; arbitrary command text is not accepted.
- SQL values use parameters in the normal CRUD paths.
- Passwords are hashed with Werkzeug rather than stored in plaintext.
- Jinja templates autoescape normal HTML output, and report paragraph content is explicitly escaped.
- Nmap vulnerability output is truncated before persistence; this is a useful starting point for evidence-size limits.

## Data and compatibility assessment

Current tables are `users`, `scans`, and `findings`. Findings are tied directly to a scan and cannot represent a persistent issue across scans. The current database must be preserved. The migration path should add versioned tables and nullable columns first, backfill stable identifiers from existing scan/finding rows, then switch reads/writes gradually. No destructive table rewrite should be used.

The existing `instance/scanner.db` and report files are deployment data and must stay outside commits. The existing Git worktree has a user modification in `report_generator.py`; that file must not be reverted during the upgrade.

## Proposed target architecture

Retain Flask, SQLite, Nmap, ReportLab, and the existing templates initially. Introduce an application factory and small modules in this order:

- `netguard/config.py`: environment-backed validated settings.
- `netguard/extensions.py`: database/session/CSRF integration points.
- `netguard/auth/`: authentication, roles, authorization decorators, and login throttling.
- `netguard/scopes/`: approved targets, exclusions, expiration, and DNS/address validation.
- `netguard/scans/`: scan requests, queue state, worker execution, cancellation, and recovery.
- `netguard/assets/`: normalized asset identity and inventory.
- `netguard/findings/`: fingerprints, observations, lifecycle, remediation, and comparison.
- `netguard/intelligence/`: NVD, EPSS, KEV clients and cache.
- `netguard/assessment/`: network, HTTP, TLS, and evidence redaction services.
- `netguard/reports/`: authorized report generation and safe exports.
- `netguard/audit/`: immutable audit events and notifications.
- `migrations/`: versioned SQLite-compatible migrations.

The first implementation slice can remain compatible with the current flat modules through adapters. A full rewrite is not necessary.

## Initial risk register

| Risk | Impact | Likelihood | Treatment |
|---|---:|---:|---|
| Unscoped target can be scanned | Critical | High | Scope model and validation before scan creation/execution |
| Any user can access all scans | High | High | RBAC and object-level authorization |
| Restart loses scan work | High | High | Persistent queue and recoverable states |
| Migration damages existing SQLite data | High | Medium | Backup, versioned additive migrations, restore test |
| NVD rate limiting slows scans | Medium | High | Cache, backoff, bounded enrichment |
| Evidence leaks secrets | High | Medium | Redaction and evidence size/type policy |

## Baseline evidence

- `python -m compileall -q .`: passed.
- Importing `app` and enumerating Flask routes: passed; 12 application routes plus static serving were registered.
- No pytest suite was present in the project at audit time; no passing test result is claimed.
- Requirements declare only Flask and ReportLab. The selected system interpreter is Python 3.15.2.

## Milestone 1 disposition

Milestone 1 implemented the first security foundation slice described below: persistent configuration, CSRF, safe redirects, registration lockdown, role-based object authorization, additive scope tables, scan-time scope revalidation, isolated hardened XML imports, one-worker default concurrency, and focused tests. The original findings that remain are the durable worker queue, shared rate limiting, audit logging, full port-profile enforcement, and later lifecycle/intelligence modules. See `docs/MILESTONE_1_REPORT.md` for the actual test and backup results.

## Immediate next step

Begin Milestone 2 only after approval: separate the additive schema work into explicit migration steps and replace the process-local executor with a persistent bounded queue.

# Milestone 1 implementation report (historical)

> This document records the original milestone. For current NetGuard 2.1 status, use [FINAL_AUDIT_REPORT.md](FINAL_AUDIT_REPORT.md). Statements describing later work as future are historical notes.

Date: 2026-11-25
Status: Complete for the defined Milestone 1 scope; later milestones are now recorded in the NetGuard 2.1 audit.

## 1. Features implemented

- Validated environment configuration with persistent development secret storage and production-safe debug/session behavior.
- CSRF protection, POST-only logout, safe local redirects, login throttling, and session renewal.
- Administrator, Security Analyst, and Viewer roles with administrator-controlled user creation.
- Additive SQLite security schema for roles, scan ownership, authorized scopes, and schema version tracking.
- Explicit authorized IP/CIDR/domain/subdomain scopes with expiry, exclusions, private/lab opt-in, target limits, rate/concurrency metadata, approved-port metadata, and notes.
- Authorization checks before scan creation and immediately before scan execution.
- Cross-user scan, progress API, history, and report access protection.
- Secure isolated XML imports using `defusedxml`, entity/DOCTYPE rejection, request/upload limits, unique temporary files, and cleanup.
- Default active scan concurrency reduced to one.
- Pytest harness using temporary SQLite databases, mocked executor/network behavior, and local fixtures.

## 2. Vulnerabilities fixed

Fixed the Milestone 1 audit findings for CSRF, GET logout, open registration by default, unsafe redirects, unrestricted scan/report object access, unscoped scan creation, private-target handling, shared upload filenames, XML entity/expansion risk, missing request limits, ephemeral development secret keys, and missing role boundaries.

## 3. Files

Added: `config.py`, `security.py`, `scope.py`, `tests/`, `templates/error.html`, `templates/scopes.html`, `templates/users.html`, `.env.example`, `CHANGELOG.md`, and the three Milestone 1 documents.

Modified: `app.py`, `database.py`, `scanner.py`, `importers.py`, `requirements.txt`, `.gitignore`, `README.md`, relevant templates, and `static/css/app.css`.

Preserved: the pre-existing user change in `report_generator.py`.

## 4. Database changes

The existing users, scans, findings, and reports remain. Additive changes add `schema_version`, `roles`, `authorized_scopes`, `users.role`, `scans.owner_id`, and `scans.scope_id`, with indexes. The original deployment administrator was retained; no public account names are documented here.

## 5. Backup and restore

Backup and isolated restore both succeeded. See `docs/DATABASE_BACKUP_RESTORE.md` for the path, counts, and commands.

## 6. Test results

Command: `python -m pytest -q`
Result: **20 passed, 0 failed, 0 skipped**.

The suite covers authentication, CSRF, logout method, throttling, registration policy, redirects, roles, ownership, scope validation/expiry/exclusions, DNS/private-address handling, command injection resistance, XML security, upload cleanup/isolation, database preservation, Nmap parsing, import, and PDF regression behavior. No live scan or external NVD call was performed.

## 7. Remaining limitations

The process-local executor remains until Milestone 2. Login throttling is not shared between processes. Audit logs, persistent job recovery, full port-profile enforcement, report lifecycle protection, and HTTP/TLS redirect assessment remain future work.

## 8. Windows startup

```powershell
cd path\to\network-vulnerability-scanner
$env:NETGUARD_ENV = "development"
$env:NETGUARD_SECRET_KEY = "replace-with-at-least-32-random-characters"
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. Existing installations use the migrated Administrator account. Create an authorized scope at `/scopes` before starting a scan.

## 9. Manual verification

1. Confirm `/register` returns not found by default.
2. Sign in as the administrator created during setup; verify `/users` and `/scopes` are available.
3. Create an approved lab scope with private/lab enabled and an expiration date.
4. Confirm a target outside the scope is rejected before a scan record is created.
5. Confirm a viewer can view neither another user’s scan nor its report.
6. Upload a valid Nessus/OpenVAS XML file twice and confirm both requests complete without a shared temporary filename.

## 10. Milestone 2 readiness

Ready to begin after approval. The next step is the persistent bounded scan queue, versioned migration separation, restart recovery, cancellation, and worker lifecycle—not additional Milestone 1 scope.

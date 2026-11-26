# NetGuard 2.1 final audit report

Date: 2026-11-26

## Scope

The audit compared the implemented code, routes, templates, database schema, tests, launch scripts, and release documentation with every item in [UPGRADE_PLAN.md](./UPGRADE_PLAN.md). Existing SQLite records were treated as protected data; no destructive migration was used.

## Findings addressed

- Added a role-aware operational workspace for assets, vulnerabilities, queue operations, schedules, comparisons, risk, notifications, audit records, remediation/SLA tracking, and report export links.
- Added object-level authorization for assets, finding lifecycle changes, risk/remediation queries, and remediation mutations.
- Enforced approved scope ports in URL assessment and revalidated scan scope immediately before execution.
- Added Windows process-group-aware subprocess cancellation and worker exception handling.
- Added failed/cancelled scan retry as a new persistent scan record, preserving the original attempt.
- Removed automatic historical inventory backfill from every Flask import; [migrate_inventory.py](../migrate_inventory.py) is now an explicit one-shot operation.
- Added Windows CI, architecture/database diagrams, a fictional sanitized report fixture, and release documentation.
- Added a documented `.env.example`, a root MIT license for NetGuard source, a public-release `.gitignore`, and third-party licensing notes for the optional Nmap bundle.
- Sanitized public documentation and screenshots to use fictional documentation-space data only; personal deployment usernames, private paths, and live scan records are not included in the release archive.
- Added a clean-release installation check and validated the final archive contents, including `.env.example` and excluding actual `.env` files, databases, caches, and generated reports.

## Acceptance evidence

| Check | Result |
|---|---|
| Python compilation | Passed |
| Automated tests | 36 passed after the NetGuard 2.1 additions |
| Clean archive installation | Passed: dependencies installed in a fresh virtual environment and 36 tests passed from the extracted release root |
| Route/UI authorization tests | Passed for viewer, analyst, and administrator boundaries |
| Scope and approved-port tests | Passed with DNS and private-target fixtures mocked |
| Database preservation | Existing live database was backed up before changes; no records were deleted |
| Dependency vulnerability audit | Passed in the final extracted-release virtual environment: `pip-audit -r requirements.txt` reported no known vulnerabilities after updating pytest to the fixed 9.0.3+ range |
| Secret scan | High-confidence credential-pattern scan and public-documentation privacy scan found no matches; no dedicated `gitleaks`, `trufflehog`, or `detect-secrets` executable was available locally |
| Release archive | Passed: `NetGuard-v2.1.0-GitHub.zip` contains `.env.example`, LICENSE, CI, and bundled Nmap notices; actual `.env`, databases, caches, bytecode, and local instance data are absent |
| MIT eligibility review | NetGuard application source is treated as project-authored and eligible for MIT licensing; bundled Nmap remains under its own third-party licenses. This is a project review, not legal advice |
| GitHub Actions execution | Workflow is present and configured, but no hosted GitHub run was performed from this workspace |
| External scans | Not run; only authorized local/test fixtures are in scope |
| Browser visual workflow | Passed local smoke test: eight analyst workspace views returned HTTP 200, administrator-only audit returned HTTP 403, and sanitized dashboard/assets screenshots were captured |

## Remaining limitations

Live Nmap behavior, SMTP delivery, external NVD/EPSS/KEV refresh, and Windows CTRL_BREAK behavior were not exercised against an external target in this audit. They remain configuration- and environment-dependent. See [KNOWN_LIMITATIONS.md](./KNOWN_LIMITATIONS.md).

The existing initial Git history contains a personal author email. It is not present in the release ZIP, but the history was intentionally not rewritten because that is an irreversible publication decision. Review or rewrite that metadata before making the repository public if privacy requires it.

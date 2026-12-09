# NetGuard upgrade handoff

## Done

- Session 0.1 on `phase0-quick-fixes`. Both PowerShell scripts select Python from the project virtual environment or PATH.
- Setup, registration when enabled, and admin user creation share a 12-character password minimum. Login shows the registration link only when enabled.
- Flask applies five security headers across responses. The CSP allows existing inline progress-bar styles while restricting scripts to the app's origin.
- The risk view shows the CVSS, EPSS, KEV, criticality, and exposure contributions. Formatted the workspace script with Prettier and removed the unused index template.

- Session 1.2 on `phase1-foundation`. Added ten ordered migrations, transactional rollback, and an explicit `python -m migrations` command. The Windows installation docs give the backup and upgrade order.

- Session 1.3. Added `netguard.create_app()` and moved routes to blueprints. Verified the same 37 HTTP rules and methods against the previous commit. The factory creates per-app extensions and the existing launchers start background services.

- Session 1.4. Split the API into assets, findings, remediation, schedules, and admin blueprints and moved SQLite operations into domain repositories under `database/`. All 14 API and admin HTTP rules retain their paths and methods.

- Session 1.5 demo. Added a local read-only app with three fictional accounts and 36 assessments over roughly 60 days, plus a Compose file that binds to loopback.

- Session 2.1 on `phase2-ui`. All pages share a base template and a dark-first theme with a persistent light toggle, local fonts, and consistent severity badges. Verified login, theme persistence, and the risk workspace in Chrome.

- Session 2.2. Added the responsive role-aware shell, breadcrumbs, unread notifications, user menu, and a keyboard-accessible command palette that searches pages and assets. Verified desktop and mobile layouts in Chrome.

- Session 2.3. Added the risk posture score and trend, KPI deltas, severity and observation charts, top assets, prioritized findings, remediation progress, scan queue, and recent activity. The dashboard and `/api/dashboard` scope data to the signed-in user.

- Session 2.4 results UI. Added a severity bar, filter chips, sortable result columns, and confidence tooltips that support keyboard focus.

## In progress

None.

## Next

Scope assignment from Session 1.1 and the live scanning flow in Session 2.4 remain pending. Session 2.5 can add a finding drawer and remediation workflow.

## Verification

Run `python -m compileall -q .`, `python -m pytest -q`, and `node --check static/js/app.js` from the repository root.

The Session 1.4 mypy check remains unverified. PyPI interrupted both the Windows wheel and pure-Python wheel downloads.

The demo passed the Flask integration checks and Compose configuration validation. Docker Desktop timed out starting its Linux engine, so a container build and launch remain unverified.

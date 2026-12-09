# NetGuard upgrade handoff

## Done

- Session 0.1 on `phase0-quick-fixes`. Both PowerShell scripts select Python from the project virtual environment or PATH.
- Setup, registration when enabled, and admin user creation share a 12-character password minimum. Login shows the registration link only when enabled.
- Flask applies five security headers across responses. The CSP allows existing inline progress-bar styles while restricting scripts to the app's origin.
- The risk view shows the CVSS, EPSS, KEV, criticality, and exposure contributions. Formatted the workspace script with Prettier and removed the unused index template.

## In progress

None.

## Next

The foundation sessions are pending. Review scope ownership and authorization boundaries before changing scan access in Session 1.1.

## Verification

Run `python -m compileall -q .`, `python -m pytest -q`, and `node --check static/js/app.js` from the repository root.

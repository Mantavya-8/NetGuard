# GitHub release metadata

Use the following metadata when publishing the public repository:

- Repository name: `NetGuard`
- Description: `A lightweight vulnerability management platform featuring Nmap scanning, asset inventory, risk scoring, threat intelligence, RBAC, and automated security reporting.`
- Visibility: Public
- Release tag: `v2.1.0`
- Release archive: `NetGuard-v2.1.0-GitHub.zip`
- Topics: `cybersecurity`, `vulnerability-scanner`, `network-security`, `python`, `flask`, `nmap`, `vulnerability-management`, `security-automation`, `sqlite`, `threat-intelligence`, `risk-management`

## Publication boundary

The clean archive contains source, documentation, tests, CI, diagrams, screenshots, and the fictional sample report. It excludes `.env`, databases, secret keys, backups, generated reports, caches, local environments, and archives.

The archive does not contain the `.git` directory. The current local history does contain a personal author email in its initial commit; history rewriting was not performed as part of release preparation. Review that metadata before public publication if required by the maintainer.

## Verified versus operationally untested

Verified locally: compilation, automated tests, clean extracted-release installation, dependency audit with no known vulnerabilities, role-aware browser routes, health endpoint, additive backup/restore, sanitized release contents, and screenshot generation from documentation-space data.

Not verified locally: GitHub Actions execution on GitHub, live Nmap scans, external NVD/EPSS/KEV refresh, and SMTP delivery. The CI workflow also runs `pip-audit` in a clean GitHub runner; its hosted result must be reviewed after publication.

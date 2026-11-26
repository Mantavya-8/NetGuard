# NetGuard 2.1 release checklist

Final archive name: `NetGuard-v2.1.0-GitHub.zip`

- [x] Source code, tests, launch scripts, and requirements included.
- [x] `python -m compileall -q .` passes.
- [x] Automated Pytest suite passes.
- [x] Dependency vulnerability audit passed in a fresh extracted-release virtual environment; `pip-audit -r requirements.txt` reported no known vulnerabilities.
- [x] Clean extracted-release installation verified in a fresh virtual environment; 36 tests passed from the extracted project root.
- [x] Database changes are additive and existing records were backed up.
- [x] `.env`, SQLite databases, secret keys, reports, caches, and private backups excluded from release archives.
- [x] `.env.example` included with safe placeholders and supported variable comments.
- [x] MIT `LICENSE` added for NetGuard source; third-party Nmap licensing retained separately.
- [x] High-confidence secret-pattern and public-documentation privacy scans completed with no findings.
- [x] CI workflow added at `.github/workflows/ci.yml`.
- [x] Architecture and database diagrams added in `docs/`.
- [x] Sanitized fictional report added at `examples/sample_vulnerability_report.json`.
- [x] Local browser smoke check captured dashboard and asset workspace screenshots.
- [x] Windows installation, backup, security, and known-limitations documentation included.
- [ ] Maintainer must set a production secret and verify the local browser workflows on the deployment laptop.
- [ ] Maintainer must run only authorized lab scans and record the target, scope, and approval.
- [ ] Maintainer must configure and test optional NVD/EPSS/KEV and SMTP integrations if needed.
- [ ] GitHub-hosted Actions run, repository metadata, public visibility, and `v2.1.0` tag/release must be verified after publication.
- [ ] Existing Git history contains a personal author email; rewrite history only after an explicit maintainer decision.

The release is portfolio-ready for source review. The unchecked items are environment-specific operational checks and are intentionally not represented as completed test results.

# Milestone 2 implementation report

Date: 2026-11-25

## Implemented

- Added additive schema version 2 tables for persistent scan jobs and execution logs.
- New scans create one durable queue job in the same SQLite transaction.
- Added atomic `BEGIN IMMEDIATE` job claiming with a single worker by default.
- Added queued, running, completed, failed, cancelled, and partially-completed states.
- Added cancellation markers, persisted progress through the existing scan record, heartbeats, stale-job recovery, retry metadata, and bounded execution timeouts.
- Added queue and cancellation APIs with the existing role and CSRF controls.
- Added a Windows-compatible daemon worker that reuses the existing scanner adapter.
- Legacy scans remain readable and are not silently re-executed during migration.

## Verification

- Pre-migration backup: `instance/backups/scanner-milestone2-prechange-20261125.sqlite`.
- `python -m compileall -q app.py database.py scanner.py worker.py tests`: PASS.
- `python -m pytest -q`: PASS — 24 passed, 0 failed, 0 skipped.

## Limitations

The worker currently uses the scanner's bounded subprocess calls and cooperative cancellation between target hosts. A future hard-kill implementation for an individual Nmap process should use `subprocess.Popen` process-group handling on Windows and be validated against the installed Nmap build before enabling it by default. Multi-worker deployments should use one configured worker instance unless an external single-instance lock is added.

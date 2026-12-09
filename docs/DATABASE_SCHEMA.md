# Database schema

Schema migrations live in the [migrations directory](../migrations). NetGuard applies pending versions in order within a SQLite transaction and records successful versions in `schema_migrations`. Older releases prefilled `schema_version`. On the first upgrade, NetGuard replays the additive migrations and preserves the old version table and application data.

Core tables: `users`, `roles`, `authorized_scopes`, `scans`, `findings`, `scan_jobs`, and `scan_job_logs`.

Management tables: `assets`, `asset_identifiers`, `asset_services`, `detection_evidence`, `finding_records`, `finding_observations`, `finding_status_history`, `risk_assessments`, `cve_intelligence`, `epss_intelligence`, `kev_intelligence`, `schedules`, `schedule_executions`, `audit_events`, `notifications`, and `remediation_tasks`.

All new tables use foreign keys and indexes for ownership, queue state, asset lookup, observation history, risk history, schedule due time, audit chronology, and notification status. No destructive migration is performed.

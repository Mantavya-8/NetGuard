# Database schema

Schema versions are additive and recorded in `schema_version`. Legacy tables remain readable.

Core tables: `users`, `roles`, `authorized_scopes`, `scans`, `findings`, `scan_jobs`, and `scan_job_logs`.

Management tables: `assets`, `asset_identifiers`, `asset_services`, `detection_evidence`, `finding_records`, `finding_observations`, `finding_status_history`, `risk_assessments`, `cve_intelligence`, `epss_intelligence`, `kev_intelligence`, `schedules`, `schedule_executions`, `audit_events`, `notifications`, and `remediation_tasks`.

All new tables use foreign keys and indexes for ownership, queue state, asset lookup, observation history, risk history, schedule due time, audit chronology, and notification status. No destructive migration is performed.

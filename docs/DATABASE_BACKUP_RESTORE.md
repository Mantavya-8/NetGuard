# Database backup and restore record

Date: 2026-11-25

## Backup performed

Before the Milestone 1 schema migration, SQLite’s online backup API copied:

`instance/scanner.db` → `instance/backups/scanner-milestone1-20261125.sqlite`

The source was not modified or locked destructively. The backup is ignored by Git and contains deployment data; it must not be committed or uploaded.

## Recorded baseline

| Item | Value |
|---|---:|
| Tables | `scans`, `findings`, `users` plus SQLite internal tables |
| Users | 1 |
| Scans | 6 |
| Findings | 87 |
| Existing users | Deployment data; names intentionally omitted from public documentation |

The initial administrator role assignment was applied after the backup. Account names and deployment-specific paths are intentionally omitted from this public document.

## Restore verification

The backup was restored into the isolated, Git-ignored path:

`instance/backup-restore-verification/restored.sqlite` (local ignored path)

The restored database opened successfully and reported the same tables and counts: 1 user, 6 scans, and 87 findings. No production database or report was deleted.

## Windows restore command

Stop the application, preserve the current database, then use SQLite’s backup API or replace the database only after verifying the destination path. A safe application-level verification is:

```powershell
$py = "python"
& $py -c "import sqlite3; s=sqlite3.connect('instance/backups/backup.sqlite'); d=sqlite3.connect('instance/restored.sqlite'); s.backup(d); d.close(); s.close()"
```

Do not overwrite `instance/scanner.db` without a fresh backup and explicit operational approval.

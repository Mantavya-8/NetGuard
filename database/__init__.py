"""Database setup and public compatibility imports for NetGuard repositories."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from migrations import apply_migrations

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "instance" / "scanner.db"


class _Connection(sqlite3.Connection):
    """Close repository connections after their transaction completes."""

    def __exit__(self, *args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=5, factory=_Connection)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db() -> None:
    with closing(get_connection()) as connection:
        apply_migrations(connection)


# Load repositories after defining the shared connection factory.
from .scans import (
    compare_scans as compare_scans,
    create_scan as create_scan,
    dashboard_metrics as dashboard_metrics,
    dashboard_stats as dashboard_stats,
    get_scan as get_scan,
    import_scan as import_scan,
    list_scans as list_scans,
    update_scan as update_scan,
)
from .jobs import (
    JOB_STATES as JOB_STATES,
    claim_next_job as claim_next_job,
    finish_job as finish_job,
    get_job as get_job,
    get_job_for_scan as get_job_for_scan,
    heartbeat_job as heartbeat_job,
    is_job_cancel_requested as is_job_cancel_requested,
    list_jobs as list_jobs,
    log_job as log_job,
    recover_stale_jobs as recover_stale_jobs,
    request_job_cancel as request_job_cancel,
    requeue_job as requeue_job,
)
from .assets import (
    list_assets as list_assets,
    update_asset as update_asset,
)
from .findings import (
    VALID_FINDING_STATUSES as VALID_FINDING_STATUSES,
    VALID_STATUS_TRANSITIONS as VALID_STATUS_TRANSITIONS,
    add_finding as add_finding,
    finding_fingerprint as finding_fingerprint,
    finding_record_access as finding_record_access,
    list_finding_records as list_finding_records,
    set_finding_status as set_finding_status,
)
from .inventory import (
    backfill_inventory as backfill_inventory,
    sync_scan_inventory as sync_scan_inventory,
)
from .risk import (
    list_risk_assessments as list_risk_assessments,
)
from .users import (
    create_user as create_user,
    create_user_with_role as create_user_with_role,
    get_user as get_user,
    get_user_by_id as get_user_by_id,
    list_users as list_users,
    update_user_role as update_user_role,
    user_count as user_count,
)
from .scopes import (
    create_scope as create_scope,
    grant_scope as grant_scope,
    get_scope as get_scope,
    list_scopes as list_scopes,
    list_scope_grants as list_scope_grants,
    revoke_scope_grant as revoke_scope_grant,
    scopes_for_user as scopes_for_user,
    update_scope as update_scope,
)
from .audit import (
    audit_event as audit_event,
    list_audit_events as list_audit_events,
)
from .remediation import (
    create_remediation as create_remediation,
    list_remediation_tasks as list_remediation_tasks,
    remediation_access as remediation_access,
    remediation_metrics as remediation_metrics,
    update_remediation as update_remediation,
)
from .notifications import (
    create_notification as create_notification,
    list_notifications as list_notifications,
)
from .schedules import (
    create_schedule as create_schedule,
    due_schedules as due_schedules,
    list_schedules as list_schedules,
    update_schedule_run as update_schedule_run,
)

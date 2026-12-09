# Architecture

NetGuard is a lightweight modular monolith:

- `netguard.create_app()` configures Flask and registers the auth, main, scan, and domain-specific API blueprints. `app.py` exposes the application for existing launch commands, and the launchers start the worker and scheduler.
- The `database` package groups SQLite operations by domain and preserves existing imports such as `from database import get_scan`. Inventory updates coordinate the asset, finding, risk, and notification repositories.
- SQLite stores legacy scans/findings plus additive assets, evidence, lifecycle, intelligence, risk, scheduling, audit, notification, and remediation records.
- The persistent queue is claimed with SQLite `BEGIN IMMEDIATE`; one daemon worker is the default resource limit.
- Nmap is invoked with argument lists and bounded timeouts. The scanner revalidates scope and approved ports immediately before execution.
- The scheduler creates ordinary authorized queue jobs and records execution history.
- ReportLab creates PDF output; standard-library CSV/JSON exporters provide machine-readable output.

The application binds to `127.0.0.1` by default. External deployment, distributed workers, and live scans require separate operational authorization and hardening.

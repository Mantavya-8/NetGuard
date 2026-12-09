# Windows installation

1. Open PowerShell in the project directory.
2. Copy `.env.example` to `.env` and set a random `NETGUARD_SECRET_KEY` of at least 32 characters for production.
3. Install dependencies with `python -m pip install -r requirements.txt`.
4. Ensure the bundled or PATH `nmap.exe` is available.
5. Run `./start_netguard.ps1` or `python run_server.py`.
6. Open `http://127.0.0.1:5000/setup`, create the first administrator with a password of at least 12 characters, create an authorized scope, and only then submit scans.

Use `./backup_db.ps1` before operational changes. Restore only after stopping the application and creating a fresh backup. The application does not expose itself publicly by default.

The startup and backup scripts use `.venv/Scripts/python.exe` when it exists in the project. Otherwise, they use `python` from PATH. Public registration is disabled by default. Administrators can create additional accounts from the Users page.

## Upgrade an existing installation

Stop NetGuard, then run these commands from the project directory using the project's Python environment.

```powershell
./backup_db.ps1
python -m migrations
```

Restart NetGuard after the schema upgrade succeeds. If historical asset and finding inventory still needs to be backfilled, run `python migrate_inventory.py` after the backup and schema upgrade.

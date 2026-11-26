# Deployment

For this Windows laptop profile, use the modular localhost deployment: SQLite, one scan worker, one scheduler thread, and Waitress. `run_server.py` starts the worker and scheduler before serving Flask on `127.0.0.1:5000`.

Keep `.env`, `instance/`, backups, reports, and Nmap binaries protected. Back up the database before schema or operational changes. Do not publish the service directly to the internet. If a reverse proxy is later introduced, configure TLS, authentication boundaries, request limits, and trusted proxy handling separately.

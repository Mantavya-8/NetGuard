# NetGuard 2.1 test report

Test date: 2026-11-26

## Verified checks

| Check | Result | Evidence |
|---|---|---|
| Python compilation | PASS | `python -m compileall -q .` |
| Automated tests | PASS | 36 passed, 0 failed |
| Test runtime | MEASURED | 29.79 seconds with `pytest --durations=10` |
| Clean release install | PASS | Final ZIP extracted to a new directory, dependencies installed in a new virtual environment, compilation passed, and 36 tests passed in 21.56 seconds |
| Local health endpoint | PASS | HTTP 200 with database and worker status |
| Browser workspace smoke test | PASS | Assets, vulnerabilities, comparison, risk, notifications, remediation, queue, and schedules returned HTTP 200 for an analyst; audit returned HTTP 403 |
| Backup and restore | PASS | Isolated SQLite restore opened successfully with matching protected record counts |
| Dependency audit | PASS | In a fresh virtual environment extracted from the final release archive, `pip-audit -r requirements.txt` reported no known vulnerabilities after the pytest constraint update |
| External network scans | NOT RUN | No external or unauthorized target was scanned |
| External intelligence refresh | NOT RUN | NVD/EPSS/KEV integrations remain optional and environment-dependent |

## Scope

Automated tests use temporary SQLite databases, mocked execution/network operations, and fictional documentation-space data. They verify application behavior but do not certify Nmap accuracy, SMTP delivery, external intelligence freshness, or Windows process termination under every OS configuration.

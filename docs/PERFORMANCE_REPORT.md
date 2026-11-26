# NetGuard 2.1 performance report

Date: 2026-11-26

## Test environment

The requested target profile is an Intel Core i5-1135G7, 8 GB RAM, Windows 11 laptop with SSD/HDD storage. Automated verification was performed in the configured Windows Python environment; no claim is made that the host was idle or that every measurement represents a production scan.

## Measured results

Measurements below are from the commands run for this release and should be refreshed on the deployment laptop before capacity planning:

| Workload | Result |
|---|---|
| `python -m pytest -q --durations=10` | 36 passed; 29.79 seconds wall time |
| Final extracted-release `pytest -q` | 36 passed; 21.56 seconds wall time in a fresh virtual environment |
| Final extracted-release `pip-audit -r requirements.txt` | No known vulnerabilities found |
| `python -m compileall -q .` | Passed |
| Default active scan concurrency | 1 worker / 1 active scan |
| Nmap service command timeout | 120 seconds per target |
| Nmap vulnerability command timeout | 150 seconds per target |
| HTTP assessment body limit | 65,536 bytes |
| Upload limit | 5 MiB by default |

## Optimization decisions

- SQLite remains the low-overhead local store with targeted indexes and short-lived connections.
- The default worker is single-concurrency to avoid exhausting 8 GB RAM during Nmap scripts.
- Subprocesses are bounded and cancellation-aware; the worker does not create an unbounded process pool.
- Historical inventory migration is explicit rather than repeated at every web/worker import.
- External threat intelligence is cached and failure-tolerant instead of blocking a scan.

## Not measured

No external network scan, multi-host benchmark, NVD refresh benchmark, or SMTP benchmark was run. Those require an authorized lab environment and explicit operational test data. The release therefore does not claim a throughput or latency SLA.

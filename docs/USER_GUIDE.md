# User guide

Create the first administrator at `/setup`, then sign in. Administrators create approved IP, CIDR, and domain scopes with optional private-lab approval, exclusions, target limits, and approved ports.

Security Analysts can submit Quick or Deep scans within their scopes. The durable queue shows queued/running/completed/failed/cancelled jobs; a scan can be cancelled through the results API. Viewers can inspect authorized results without starting scans.

Use the inventory and vulnerability APIs for asset/service history, evidence, finding ownership, lifecycle transitions, risk breakdowns, remediation tasks, notifications, and scan comparison. Export only data you are authorized to handle. XML import accepts hardened report files and preserves the original finding history.

On a completed scan’s results page, select a severity chip to filter findings or click a column heading to sort. Hover over or focus a confidence label to read its description. Severity filters apply to the table. The download buttons export the full scan.

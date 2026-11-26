# Threat model

Primary threats are unauthorized scanning, SSRF/DNS rebinding, command injection, malicious XML, session/CSRF abuse, cross-user data access, CSV formula injection, stale workers, and accidental disclosure of credentials or evidence.

Mitigations include explicit scopes, DNS and private-address checks, no shell command construction, Nmap argument lists, bounded uploads, defused XML parsing, CSRF tokens, backend RBAC/object checks, safe CSV values, queue heartbeats/recovery, and localhost-only deployment defaults.

Residual risks include process-local login throttling, cooperative rather than guaranteed hard-kill cancellation for an active Windows subprocess, single-instance scheduler assumptions, and the inherent limits of banner/version-based vulnerability detection.

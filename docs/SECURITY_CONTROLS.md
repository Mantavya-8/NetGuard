# Milestone 1 security controls

## Implemented controls

- Persistent secret key: configured through `NETGUARD_SECRET_KEY`; development falls back to an ignored `instance/secret.key`, while production requires an explicit 32-character key.
- Secure sessions: HTTP-only, SameSite=Lax, permanent eight-hour lifetime, and secure-cookie opt-in/default for production.
- Production safety: debug is forced off when `NETGUARD_ENV=production`; request and upload limits are configurable.
- CSRF: all state-changing requests require a session token or `X-CSRF-Token` header.
- Authentication: password hashes remain Werkzeug hashes, authentication renews the session, and failed login attempts are throttled in-process.
- Registration: public registration is disabled unless explicitly enabled; administrator user creation is available at `/users`.
- RBAC: Administrator, Security Analyst, and Viewer roles are enforced by backend decorators.
- Object authorization: scan result, progress API, history, and report access are limited to the owning user unless the requester is an Administrator.
- Scope authorization: scans require an active approved IP, CIDR, domain, or subdomain scope. Scope expiration, exclusions, private/lab approval, target limits, and approved ports are stored.
- Execution revalidation: the scan worker rechecks the target and scope immediately before execution. Nmap remains list-argument based with no arbitrary command input.
- XML imports: size limits, XML-content validation, rejection of DOCTYPE/entity/system declarations, `defusedxml`, unique temporary files, and guaranteed cleanup are used.
- Error handling: upload-size and unexpected errors return generic safe pages rather than tracebacks.

## Deliberate Milestone 1 limitations

- Login throttling is process-local; shared/distributed rate limiting belongs after the persistent worker/API architecture.
- Active scan cancellation is cooperative between target hosts; hard-kill process-group termination remains a documented Windows limitation.
- Scope approved-port metadata is enforced by the scanner and fallback collector immediately before execution.

## NetGuard 2.0 additions

- Scan execution uses a persistent SQLite queue with atomic claims, heartbeats, stale recovery, cancellation markers, bounded retries, and one active worker by default.
- Approved ports and authorized target counts are enforced immediately before execution and applied to Nmap/fallback collection.
- Asset and finding records preserve historical observations and structured evidence; suspected CPE matches remain explicitly distinguishable from confirmed findings.
- HTTP/TLS assessment validates the authorized hostname and resolved addresses, does not follow redirects automatically, and reports missing headers conservatively.
- CSV exports neutralize spreadsheet formula prefixes. Audit events are append-only through the application API, with administrator-only viewing.

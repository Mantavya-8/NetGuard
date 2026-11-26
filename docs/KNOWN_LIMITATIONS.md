# Known limitations

- Windows cancellation now terminates the Nmap process group when supported, but a forced fallback may still leave OS-level cleanup to Windows.
- Login throttling remains process-local and is not shared across multiple web processes.
- The default scheduler assumes one running scheduler instance.
- NVD, EPSS, and KEV data are optional external intelligence; offline operation leaves fields unavailable and visible.
- Version/CPE matches can be suspected rather than verified. Analysts must confirm applicability.
- TLS checks depend on the local Python/OpenSSL trust store and supported protocol/cipher APIs.
- No live network scan is run by the automated test suite.
- The application is designed for a single local Windows deployment; distributed workers and internet-facing hosting require additional hardening.

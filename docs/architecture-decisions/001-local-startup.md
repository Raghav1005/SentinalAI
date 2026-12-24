# ADR 001 - Local development startup

Accepted for Phase 1 on 24 December 2026. The user approved starting with SentinelAI, local Keycloak with two synthetic tenants and Docker Compose on Windows with WSL2. This supersedes the pending handoff in the original design.

Validate configuration before opening sockets. Use only the Python standard library for this module. Fix the HTTPS gateway origin, realm issuer and API audience for local development. Allow the Compose database name or IPv4 loopback. Reject production mode and unexpected SENTINEL_ variables.

The trusted operator supplies a private local directory. Reads are bounded. Reject final symlinks, invalid formats, common placeholders and shared credentials. CLI diagnostics omit supplied values. Repr redaction cannot prevent direct access or dataclass serialization. Directory trust, permissions and credential randomness remain operator responsibilities.

Seven unittest cases passed on Windows with Python 3.13.1, including positive and negative CLI runs. Python 3.12 remains the design target and has not been tested locally.

Next verify and lock dependencies, integrate the loader into the FastAPI factory and test private probes and error handling. PostgreSQL migrations and row security, Keycloak, authorization, audit, quotas and private Compose remain pending. Phase 1 requires clean stack startup and demonstrated cross-tenant denial.

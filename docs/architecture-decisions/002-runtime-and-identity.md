# Phase 1 runtime and identity

## Environment

Prefer an isolated Python 3.12 environment for the deployment lock per the original target. Keep the workstation interpreter untouched. Python 3.13.1 is useful for development checks. A metadata match does not prove combined binary compatibility. No confirmed need to downgrade solely because of Python 3.13.

Local metadata admits 3.13 for FastAPI 0.136.1, Pydantic 2.13.4, Starlette 1.0.0, Uvicorn 0.35.0, HTTPX 0.28.1, SQLAlchemy 2.0.49, Alembic 1.18.4, psycopg 3.3.4, PyJWT 2.15.1, spaCy 3.8.15, torch 2.14.0+cu130, Transformers 5.19.0, sentence-transformers 6.1.0, LangChain 1.3.15, LangGraph 1.2.11, Redis 6.4.0 and OpenTelemetry SDK 1.35.0. pip check found no broken requirements. Check native kernels, model files and GPU drivers separately. BGE-M3 and reranking weights are not Python packages.

PyPI metadata lists 3.13 for presidio-analyzer, presidio-anonymizer, deepeval, qdrant-client and langfuse. Ragas lists Python >=3.9. These require a clean resolver and import tests together before selection. See https://pypi.org/project/ followed by the package name. No provider SDK or external evaluator is enabled. React, Keycloak and database servers are separate runtimes.

Do not deploy the workstation environment. The package index returned no candidates. Review Starlette advisories including https://github.com/advisories/GHSA-86qp-5c8j-p5mr before locking. Verify licenses, hashes, patched dependencies and images with a trusted registry before opening any listener.

## Keycloak design

Use one development realm and two synthetic tenants. The backend is a confidential OIDC client. A single issuer centralizes MFA, recovery, credential policy and revocation. Application memberships in PostgreSQL remain authoritative for tenant and object access. This avoids local password storage but makes Keycloak availability and correct realm configuration critical.

The browser initiates authorization code flow via the backend. Store single-use state, nonce, S256 verifier and expiry server-side. Register only the exact HTTPS callback. Redeem codes server-side. Validate pinned issuer, trusted signing keys, algorithm, audience, type, expiry and nonce. Key sessions by issuer and subject. Never use email or unverified role claims to grant access.

Rotate opaque session IDs at login. Require Secure, HttpOnly, SameSite=Lax cookies, Origin checks and a session-bound CSRF token for mutations. Expire after 15 minutes idle or eight hours absolute. Require reauthentication on expiry. Revoke local session and provider grant on logout. Use separate scoped service principals. Deny on missing membership, stale grants or unavailable verification. Never expose tokens in logs or browser storage.

References [Keycloak](https://www.keycloak.org/securing-apps/oidc-layers) and [OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700). This design requires live realm validation.

## Development HTTPS acceptance

The old in-memory API and Keycloak shared the same origin. Separate the API
at https://127.0.0.1:9443 from Keycloak at https://localhost:8443 to avoid
port contention and host-only cookie sharing. Use different private keys and
exact callback registration. Keep a single worker for in-memory sessions,
ignore forwarded headers and disable Uvicorn request logging. The disposable
test opens a short-lived synthetic loopback listener. Deployment remains blocked
pending a verified lock, advisory checks and live acceptance.

The [Starlette advisory](https://github.com/advisories/GHSA-86qp-5c8j-p5mr)
includes the workstation's 1.0.0. The existing boundary compares the entire
Host header list and uses the ASGI path. Retain these controls. The project
now pins 1.11.2 with its [PyPI wheel hash](https://pypi.org/project/starlette/1.11.2/#files)
in infrastructure/starlette.txt. Validate this combination in isolation before use.

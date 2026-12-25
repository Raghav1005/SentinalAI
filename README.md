# SentinelAI

Phase 1 is under development. See IMPLEMENTATION_PROGRESS.md for verification limits.
The FastAPI factory is app.api.create_app. Direct loopback HTTPS only. Browser routes
deny login by default. Pass database_ca as an absolute path to the trusted PostgreSQL
CA file to select the Keycloak and PostgreSQL adapter. See SECURITY.md.
Do not expose it, trust forwarded headers or enable server access logs containing query strings.
GET /ready returns 503 unless the production-style identity adapter is configured,
Keycloak discovery matches its pinned endpoints and the database checks pass.
This probe covers the identity API only.

### Combined live verification

With the two local images described below, run `python -m scripts.verify_foundation`
from the project root. The SQL and identity tests run sequentially in separate
disposable environments. The identity check exercises migration 003, including
an intentional audit writer outage. During that step an audit_unavailable log
and a failed readiness check are expected. Look for the final PASS line.

### Private Compose startup

Run `python -m scripts.verify_compose` with the two previously pulled image
digests available. This command uses a unique project name, temporary secrets,
private networks and no published ports. It builds an optimized Keycloak image
from the pinned base, waits for PostgreSQL and Keycloak management readiness,
checks migrations and SQL isolation, then removes the
disposable project, its local build and volume. On startup failure the runner
classifies recent service logs before cleanup without printing raw log contents.
It does not verify the application container
or the imported realm. The live identity check above covers realm behavior.

### Offline rule checks

Run `python -m app.evaluation.safety_smoke` for synthetic-rules-v1. Results
are small regression checks for regular expressions. No model is called.

The optional guardrails dependencies in pyproject.toml enable the offline
adapter in app/guardrails/local.py. See SECURITY.md for the model contract.
Run `python -m pytest -q tests/unit/test_local_detectors.py` with these
dependencies installed to check adapter behavior using simulated logits.

From the project root, only the configuration check runs on the standard library alone.
The tests use dependencies listed in pyproject.toml and the Docker Compose CLI.
The observed Windows environment in docs/local-dependencies.txt is not approved for deployment.

~~~powershell
python scripts/check_dev.py
python -m unittest discover -s tests/unit -v
~~~

### Disposable PostgreSQL check

Run from the project root in PowerShell with Docker Desktop in Linux mode.
If postgres:16-alpine is already installed, skip the pull.

~~~powershell
docker pull postgres:16-alpine
python -m scripts.verify_postgres
~~~

The runner selects the local repository digest and prints it for review. It starts
one temporary container with no network or port publishing and a memory-backed
database, applies migrations 001 and 002, exercises two synthetic tenants and
stops only its own container. Docker removes the test container on exit. No
existing PostgreSQL instance or Compose volume is used. This is a SQL smoke
test, not a TLS connection or Keycloak test. A successful run ends with PASS.

### Disposable Keycloak and PostgreSQL check

Keep localhost port 8443 free. Use the local PostgreSQL 16 image from the previous
step. Run these commands in PowerShell from the project root.

~~~powershell
docker pull quay.io/keycloak/keycloak:26.8.4
python -m scripts.verify_identity
~~~

The runner starts a fresh database and identity provider from local image digests.
It generates temporary TLS keys, realm data and two synthetic users outside the
repository. Allow up to three minutes for realm discovery. Only loopback ports
are published. FastAPI runs in-process with TestClient. The browser form, token
exchange, database and revocation checks require real services. The test stops
its own containers and removes temporary files on normal exit. No system trust
store changes or existing database credentials are needed.

Expect a final PASS line. Share only the status and failure stage if it fails.
Never publish generated realm files, callback URLs, database output or tokens.

### Configuration preflight

python scripts/check_dev.py runs the preflight in a child process with disposable synthetic credentials.

For provisioned development, export the variables in .env.example and run python -m app.main. No .env file is loaded automatically. Supply an absolute local SENTINEL_SECRET_DIR outside the checkout with access restricted to the application account. Provide separate files named db_password and oidc_client_secret with independently generated URL-safe values (32 to 256 characters, optional final newline). Never serialize settings into logs.

Exit code 0 means configuration passed. Exit code 2 indicates a configuration error. Neither result tests service connectivity. See [the decision record](docs/architecture-decisions/001-local-startup.md).

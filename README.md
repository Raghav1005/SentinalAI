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

Run `python -m scripts.verify_budget` to test migration 004 against a new
disposable PostgreSQL instance. It uses the local PostgreSQL 16 Alpine image,
the existing disposable TLS fixture and synthetic grants. It needs Docker
Desktop and no paid provider. It never applies migrations to existing databases.
After the concurrency checks, the same command exercises SummaryGateway
against the disposable database. It uses synthetic assigned content, test
classifiers and an in-process provider. It verifies masked input, denied
cross-tenant access, role changes during generation, two settled charges and
one successful plus four denied gateway audit records. No model downloads
or Keycloak startup are needed for this command.

For optional local PII evaluation run `python -m scripts.verify_pii --download`
with the guardrails dependencies installed. The command downloads the public
Gravitee quantized BERT PII model, tokenizer and config at a fixed revision into
a temporary directory. It checks the published model digest before local CPU
inference. It sends no examples or model inputs over the network. Both model
and tokenizer hashes are pinned. The script reports model_only and
rules_plus_model separately. REVIEW remains active if either path misses a
synthetic expectation. The combined check exercises the same PII stage as
the gateway, without calling the other classifiers. The candidate is not
enabled in the API.

For candidate-only moderation checks, use one or both commands in PowerShell.
They download pinned revisions to temporary folders. Each run downloads fresh
files. Allow approximately 30 MB for toxicity and 750 MB for injection.

~~~powershell
python -m scripts.verify_safety --download toxicity
python -m scripts.verify_safety --download injection
~~~

The injection candidate is evaluated separately against direct injection and
jailbreak probes. It is not an independent jailbreak model. REVIEW means a
miss, false positive or unavailable candidate. Scores are for smoke testing
only. No model is deployed and no sample text is sent to an inference service.
Review the [toxicity license](https://huggingface.co/gravitee-io/bert-small-toxicity)
and [injection model card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)
before use. The runner verifies label order and both tokenizer and model hashes.
The tokenizer pins come from the initial local runs. In safety-v1, case IDs
use the category and one-based position in CASES. Keep the order fixed for
this version. A nonzero REVIEW lists unavailable candidates separately from
false positives and false negatives. Only synthetic case IDs appear in miss
details. Rerun just the affected candidate to avoid downloading both again.

For toxicity, rules_plus_model uses the gateway's direct-address rule together
with the classifier. The runner prints a separate verdict for each mode.
If model_only reports REVIEW and rules_plus_model reports PASS, the combined
policy handled every probe but the standalone model missed an expectation.
The strict comparison still exits nonzero. Repeating an unchanged run will
not correct a classifier miss. Incomplete runs cannot receive a PASS.
Case toxicity-03 informed this rule, so safety-v1 is a regression check.
Use independent labeled data to assess generalization.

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

Keep loopback ports 8443 and 9443 free. Use the local PostgreSQL 16 image from the previous
step. Run these commands in PowerShell from the project root.

~~~powershell
docker pull quay.io/keycloak/keycloak:26.8.4
python -m scripts.verify_identity
~~~

The runner starts a fresh database and identity provider from local image digests.
It generates temporary TLS keys, realm data and two synthetic users outside the
repository. Allow up to three minutes for realm discovery. Only loopback ports
are published. FastAPI runs with Uvicorn on https://127.0.0.1:9443 using a
separate TLS key. Keycloak stays on https://localhost:8443. The browser form, token
exchange, database and revocation checks require real services. The test stops
its own containers and removes temporary files on normal exit. No system trust
store changes or existing database credentials are needed.

Expect a final PASS line. Share only the status and failure stage if it fails.
Never publish generated realm files, callback URLs, database output or tokens.

Use a fresh virtual environment with the project dependencies. The original
workstation Starlette 1.0.0 is affected by GHSA-86qp-5c8j-p5mr. Install the
reviewed wheel by hash before installing the remaining project requirements.
The wheel hash covers Starlette only. Full dependency locking is pending.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes --no-deps -r infrastructure/starlette.txt
.\.venv\Scripts\python.exe -m pip install -c infrastructure/constraints-win-py313.txt ".[test,guardrails]"
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m scripts.verify_runtime
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m scripts.verify_identity
~~~

These constraints target Windows x64 Python 3.13. The offline runtime check
compares the 50 pinned versions and installed files with their local RECORD
hashes. It detects drift and corruption. It cannot authenticate the original
wheels, detect changes to RECORD itself or replace a vulnerability scan.

For separately provisioned development only, python -m app.server expects
api/tls.crt and api/tls.key plus db/tls.crt and idp/tls.crt under the secret
directory. Register exactly https://127.0.0.1:9443/v1/auth/callback and set
SENTINEL_ORIGIN to https://127.0.0.1:9443. The disposable verifier handles
these details automatically. The private Compose dependencies alone do not
provide the provisioned runtime.

### Configuration preflight

python scripts/check_dev.py runs the preflight in a child process with disposable synthetic credentials.

For provisioned development, export the variables in .env.example and run python -m app.main. No .env file is loaded automatically. Supply an absolute local SENTINEL_SECRET_DIR outside the checkout with access restricted to the application account. Provide separate files named db_password and oidc_client_secret with independently generated URL-safe values (32 to 256 characters, optional final newline). Never serialize settings into logs.

Exit code 0 means configuration passed. Exit code 2 indicates a configuration error. Neither result tests service connectivity. See [the decision record](docs/architecture-decisions/001-local-startup.md).

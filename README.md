# SentinelAI

Phase 2 offline ingestion has started. Phase 1 sign-off remains open.
See IMPLEMENTATION_PROGRESS.md for verification limits.

Run `python -m pytest -q tests/unit/test_attack_import.py` for the offline
Enterprise ATT&CK staging tests. The internal `app.ingestion.attack.stage`
function accepts bytes only from a trusted caller responsible for quarantine
storage, independent snapshot approval, current grants, malware scanning,
local guardrails and durable audit. Never generate the expected digest from
the incoming file. A successful batch is pending review with empty access
lists. No upload route, publication or search is enabled.

Run `python -m scripts.verify_ingestion` with Docker Desktop and a local
postgres:16-alpine image. This uses disposable TLS PostgreSQL, synthetic
STIX and simulated detectors. It applies migrations 001 through 005 only
inside the fixture plus migration 006 for advisory review. It checks tenant isolation, duplicate rejection, masking,
audit totals and immutable decisions.

The internal app.ingestion.review module accepts trusted server-side grants.
An importer (I) submits a snapshot. A different source administrator (A)
inspects the sanitized content and decides against its exact revision and
source digest. A duplicate digest or revision conflicts within that tenant.
Rejected inputs leave digest-only quarantine evidence for bounded byte inputs.
Keep raw files in separate controlled storage. Approval grants no search access.

### Offline advisory checks

Run `python -m pytest -q tests/unit/test_advisories.py`. The internal
`stage_advisories` entry point accepts one NVD CVE 2.0 JSON page or one
CISA KEV JSON catalog from an independently approved snapshot. The revision
is the 40-character lowercase hex ID of the trusted local manifest revision,
separate from the SHA-256 of the exact file. Only selected fields are
validated and retained. Zone-free NVD timestamps are interpreted as UTC.
KEV dates use midnight UTC for addition and catalog release for freshness.
Rejected NVD IDs are withdrawal signals. Missing IDs on a page imply nothing.
Use app.ingestion.advisory_review.submit for PostgreSQL staging. A source
administrator other than the importer reviews each exact source and digest.
An approved NVD page contributes only its listed IDs. Newest modification per
ID wins, including rejection markers. For KEV, only approve complete catalogs.
Absence from the newest approved catalog hides the prior entry. Conflicting
ties are hidden. The current function is an administrative preview with no
publication rights. No automatic synchronization or retrieval is enabled.

### Windows public feed compatibility check

Run `python -m scripts.verify_public_feed` for synthetic NVD and KEV checks
with Windows AMSI and the pinned candidate models cached by verify_policy.
Windows security provider settings apply, including any cloud submission.
Use only approved public or synthetic data. The model loader uses cached
artifacts only. A denial returns a nonzero exit even when other checks pass.
The current candidate flags a benign KEV remediation instruction.

Run `python -m scripts.verify_kev_context` with the same cache and AMSI
to compare the default detector with an experimental input format. It runs
28 synthetic probes per mode and checks a complete synthetic KEV catalog
in memory. Only the experimental injection and jailbreak checks receive
the quoted, labeled requiredAction field. The combined record still passes
through the default checks. Any classification error or quarantine in
either mode returns exit 1. A pending record still requires human review.
This command never changes the active policy or persists records.

To test a reviewed local JSON file, supply all four options. Choose
`--source attack`, `--source nvd` or `--source kev`, plus `--file`,
`--revision` and `--sha256` from an independent approved manifest. Never
derive approval from the received bytes. This diagnostic uses synthetic
identity and in-memory audit, writes no records and cannot approve data.
Keep external files outside the repository. Use an isolated resource-limited
environment for large files. A clean sample does not establish scanner efficacy.

The FastAPI factory is app.api.create_app. Direct loopback HTTPS only. Browser routes
deny login by default. Pass database_ca as an absolute path to the trusted PostgreSQL
CA file to select the Keycloak and PostgreSQL adapter. See SECURITY.md.
Do not expose it, trust forwarded headers or enable server access logs containing query strings.
GET /ready returns 503 unless the production-style identity adapter is configured,
Keycloak discovery matches its pinned endpoints and the database checks pass.
This probe covers the identity API only.

### Runtime image review

Run `python -m scripts.verify_compose --patched-java` for the updated trial.
It builds the pinned Java base with signed Ubuntu package updates in an
isolated build using only Dockerfile input. It checks that login and passwd
reach the Scout-reported shadow fix version, then uses a temporary image
tag in the network-disabled Keycloak build. It checks image identity before
removing its own tag. This experimental upgrade depends on repository
state and must be frozen and reviewed before deployment. Network access
to Ubuntu package repositories is needed during the base build.

For the original unpatched Keycloak packaging trial run
`python -m scripts.verify_compose --trial-java` with loopback ports 8443
and 9443 free. Both trials require those ports. The original trial pulls
eclipse-temurin:21.0.13.1_2-jre-noble by the previously verified digest in a temporary build
context. Only the optimized /opt/keycloak tree is copied from the existing
Keycloak build. This is a custom runtime, not the upstream container.
The existing Compose definition stays unchanged. The runner scans both
runtime images and tests the same candidate Keycloak image with the disposable
HTTPS identity fixture. A passing login test does not clear scanner findings.
The trial does not replace bundled Java libraries or promote the image.
Record the printed digest and findings before considering any change.

Run `python -m scripts.verify_compose --scan` to build both services offline
from their pinned bases, exercise health and isolation, and scan the running
image IDs before teardown. The PostgreSQL derivative removes gosu because
the service starts as postgres. It copies the resulting filesystem into a
new final stage to avoid retaining the original binary in a lower layer.
Verify the runtime results separately from
base findings. Keycloak still uses its upstream OS and dependencies. Scanner
findings and incomplete scans return nonzero. The ordinary Compose check
does not include a vulnerability scan.

### Dependency and base image review

From the isolated Windows x64 Python 3.13 environment run
`python -m scripts.verify_supply_chain`. This contacts the PyPI release
API for the public dependencies and runs Docker Scout on the local pinned
PostgreSQL and Keycloak base images. Scout may require Docker sign-in.
The optimized Keycloak build and application source are outside this scan.
No models are downloaded. If no Python advisories are reported and metadata
is complete, pip downloads the pinned wheels into a temporary directory
to verify the package hashes. Only after successful verification does the
runner create infrastructure/requirements-win-py313.lock. Review this file
before committing it. An existing different lock is never overwritten.
The local project itself is excluded. Install locked packages using
`python -m pip install --require-hashes -r infrastructure/requirements-win-py313.lock`.
An image finding can still fail the overall check after the lock is created.
REVIEW identifies findings and INCOMPLETE indicates missing scan evidence.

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

### Synthetic policy-v2 checks

Use `python -m scripts.verify_policy --download --cache` to compare the original
classifier against three experimental context formats. All four run
on the same 39 cases plus 12 standalone injection and jailbreak probes.
Another 12 probes measure performance on separate examples after selection.
These are synthetic classifier checks, not a deployment approval.
The comparison remains at REVIEW on any miss in any mode. It does not
change live decisions. The optional ignored .models directory keeps public
ONNX weights by SHA-256. Reuse verifies each copy and rejects changed bytes.
The first run after the cache upgrade also stores pinned tokenizers and
validated label mappings. Use `python -m scripts.verify_policy --cache`
thereafter for an offline run. Keep the original samples and expected
outputs fixed. Never select a format solely on the basis of these probes.

Run `python -m scripts.verify_policy` for 29 offline cases with simulated
negative model decisions. Run `python -m scripts.verify_policy --download`
for all 39 cases with the three pinned local CPU models. Each live run
downloads roughly 800 MB to temporary storage. Only model files and metadata
are requested. The same injection classifier serves both instruction checks.
This exercises the combined inspection pipeline without calling an LLM.

The cases are distinct from the original model smoke probes. They are
synthetic and have not undergone independent human review. Positive cases
require the exact prescribed mask or a denial as labeled. On negative cases
the full text must stay unchanged. Category metrics measure these policy
decisions. A denied mask request counts as incorrect redaction, even when
no information escaped. Reports include case IDs and reasons without samples.
Defects include a diagnostic for a positive model decision on input or
after masking. Other labels identify a possible stage, not a proven cause.
Detector exceptions invalidate the run. Only the live mode evaluates names
and street addresses. Do not compare the two totals as an accuracy gain.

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

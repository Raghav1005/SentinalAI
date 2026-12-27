# SentinelAI

Phases 1 through 3 have local synthetic verification. Live imports, generation
providers and production deployment remain disabled.
See [implementation progress](IMPLEMENTATION_PROGRESS.md) for verification limits
and [development challenges and decisions](docs/development-challenges.md)
for the problems, fixes and trade-offs in each phase.

### Phase 2 knowledge and retrieval

Use the Windows x64 Python 3.13 virtual environment and Linux amd64 Docker
Desktop. From the repository root, prepare the locked dependencies and
public model artifacts, then run the synthetic checks.

~~~powershell
python -m pip install --require-hashes -r infrastructure/requirements-win-py313.lock
python -m scripts.verify_runtime
python -m scripts.prepare_rag
docker pull postgres:16-alpine
python -m pytest -q
python -m scripts.verify_rag --scan
~~~

The first model preparation downloads about 182 MB into the ignored .models
directory. The first Qdrant build fetches a SHA-256 pinned release archive
and the pinned Alpine image. Docker Scout may require sign-in. The runner
starts disposable TLS services, applies migrations 001–007 to an empty
database, loads synthetic fixtures, compares retrieval modes and tests
access denial, withdrawals, publication and citation checks. The embedding
and reranking models run locally. Scanning of documents, guardrail model
responses and generation are simulated in this runner. See
[decision 004](docs/architecture-decisions/004-knowledge-retrieval.md)
and the [development report](docs/phase-2-verification.md).

The opt-in FastAPI route `POST /v1/knowledge/search` requires a trusted
`SearchService(engine, assigned)` passed to `create_app(knowledge=...)`.
The assignment callback must resolve the analyst and incident relationship
from a trusted backend. No route is registered by default. Require the
analyst session cookie, exact Origin, X-CSRF-Token and JSON with
`incident_id` (UUID) and `query`. Optional filters are `source`, `identifier`,
`platform` and `category`. The caller cannot specify a tenant or role.
The response contains evidence with exact quotes, source and version,
document and chunk IDs, hashes and offsets, plus query type, context count
and stage timings. Empty evidence is an abstention. Return 401 for missing
sessions, 403 for denied access, 422 for invalid fields, 429 on quota
exhaustion and 503 on service failure. No upload endpoint is installed.

Run `python -m pytest -q tests/unit/test_attack_import.py` for the offline
Enterprise ATT&CK staging tests. The internal `app.ingestion.attack.stage`
function accepts bytes only from a trusted caller responsible for quarantine
storage, independent snapshot approval, current grants, malware scanning,
local guardrails and durable audit. Never generate the expected digest from
the incoming file. A successful batch is pending review with empty access
lists. A separate administrator publication step is required for search.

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
publication rights. The local schedule requires explicit configuration.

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

Prepare the four digest-pinned sources and the verified Java cache before
building. From the repository root with the project virtual environment active
and Docker Desktop running Linux containers, use PowerShell.

~~~powershell
python -m scripts.prepare_keycloak
python -c "from scripts.verify_supply_chain import images; print('\n'.join(images()))" | ForEach-Object { docker pull $_ }
python -m scripts.verify_compose --scan
~~~

The first command downloads 14 locked Maven artifacts to an ignored local
cache. It rechecks existing files and stops on mismatch. The build runs
offline and verifies the checksums again. See [decision 003](docs/architecture-decisions/003-keycloak-runtime.md)
for the custom Keycloak distribution, update procedure and compatibility limits.

Keep loopback ports 8443 and 9443 free. The scan checks both running images,
then exercises the same Keycloak image with disposable TLS credentials, a
synthetic realm and two tenants. A failed or incomplete scan returns nonzero
even if login works. The private Compose project and identity fixtures are
removed on normal exit. The original distribution and JRE source images
contain packages excluded from the runtime. Never start them as services.
The PostgreSQL derivative removes gosu and copies the merged filesystem
into a fresh final stage. Repeat scanning after every rebuild.

### Dependency and base image review

From the isolated Windows x64 Python 3.13 environment run
`python -m scripts.verify_supply_chain`. This contacts the PyPI release
API for the public dependencies and runs Docker Scout on the local pinned
PostgreSQL, Keycloak, Temurin and Alpine source images. Scout may require Docker sign-in.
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

After runtime preparation and the PostgreSQL pull below, run `python -m scripts.verify_foundation`
from the project root. The SQL and identity tests run sequentially in separate
disposable environments. The identity check exercises migration 003, including
an intentional audit writer outage. During that step an audit_unavailable log
and a failed readiness check are expected. Look for the final PASS line.

### Private Compose startup

Run `python -m scripts.verify_compose` after runtime preparation. This command uses a unique project name, temporary secrets,
private networks and no published ports. It builds an optimized Keycloak image
from the pinned base, waits for PostgreSQL and Keycloak management readiness,
checks migrations and SQL isolation, then removes the
disposable project, its local build and volume. On startup failure the runner
classifies recent service logs before cleanup without printing raw log contents.
It does not verify the application container
or the imported realm. The live identity check above covers realm behavior.

### Synthetic policy-v2 checks

Run `python -m scripts.verify_foundation_safety` with the verified local
model cache for 18 separate synthetic cases using the raw classifier format.
The holdout covers exact masking, harmful input denial and benign acceptance.
Any miss or incomplete evaluation exits nonzero. The current candidates
overblock inputs and remain excluded from live generation.

Run `python -m scripts.verify_trial_safety` for the offline
[trial safety check](docs/phase-4-investigations.md#trial-safety-check).
It exercises the cached detectors on the holdout and extractive trial
inputs without sending anything to a provider. The current result is
REVIEW for the raw baseline. The opt-in incident profile is tested separately.

Run `python -m scripts.verify_detector_separation` to compare the
[offline classifier formats](docs/phase-4-investigations.md#classifier-separation)
and check whether a single threshold can separate the labeled examples.
The command uses the existing model cache. All six formats require review.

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
# Complete Runtime image review preparation first.
python -m scripts.verify_identity
~~~

The runner starts a fresh database and identity provider using the local database digest and an offline optimized Keycloak build.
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
.\.venv\Scripts\python.exe -m pip install -c infrastructure/constraints-win-py313.txt ".[test,guardrails,rag,investigation]"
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

## Phase 3 event processing

Run these checks sequentially from the configured Windows environment.
The HTTPS runner and the identity unit test both bind loopback port 9443.

```powershell
.venv/Scripts/python -m pytest -q
.venv/Scripts/python -m app.evaluation.events
.venv/Scripts/python -m scripts.verify_events --https
```

The last command requires Docker Desktop, the identity fixture prerequisites
and AMSI. It provisions disposable services and uses synthetic inputs.
See [event processing](docs/phase-3-verification.md) for the API and limits.

## Phase 4 investigations

See the [unlabeled evaluation](docs/phase-4-investigations.md#unlabeled-evaluation)
for the 120-case retrieval run, gated local Qwen generation and paired prompt comparison. Independent human review and acceptance remain open.

[Phase 4 acceptance](docs/phase-4-investigations.md#phase-4-acceptance-status)
remains open. The [cached safety checks](docs/phase-4-investigations.md#current-results-for-trial-safety-v4)
pass all six retrieval queries and replay paths. The [offline incident candidate](docs/phase-4-investigations.md#incident-field-candidate)
passes the foundation, policy, transfer and standalone development probes.
The [local Qwen drill](docs/phase-4-investigations.md#live-qwen-qualification)
passed all four synthetic cases, including abstention on unrelated evidence. No application route is enabled. See the [model approval and
independent review guide](docs/phase-4-approval.md).

See the [acceptance checklist](docs/phase-4-investigations.md#phase-4-acceptance-status)
and [analyst risk explanation](docs/phase-4-investigations.md#analyst-risk-explanation).

Use the Windows dependency lock, prepared retrieval models and Docker
Desktop described above. Run the following checks sequentially.

~~~powershell
python -m pytest -q
python -m app.evaluation.investigations
python -m scripts.verify_restore
python -m scripts.verify_node_usage
python -m scripts.verify_events --investigate --https
python -m scripts.verify_rag
~~~

The [offline benchmark preflight](docs/phase-4-investigations.md#offline-benchmark-preflight)
checks split integrity, reviewer coverage and adjudication before evaluation.
Keep held-out material under the evaluation custodian's control.

Use the [six-arm comparison](docs/phase-4-investigations.md#six-arm-comparison)
to score paired offline results against a previously frozen review bundle.

The [local provider adapter](docs/phase-4-investigations.md#local-provider-adapter)
has no registered model route. The accounting drill exercises its HTTP
contract in memory with a disposable PostgreSQL ledger.

Use the [local model integrity check](docs/phase-4-investigations.md#local-model-integrity-check)
to verify an existing candidate without dispatching a prompt.

The optional [publisher comparison](docs/phase-4-investigations.md#publisher-records)
checks weight identity offline and reports pending review.

The [independent review workflow](docs/phase-4-investigations.md#independent-review-packets)
prepares separate reviewer files, validates returned labels and tracks disputes.

A [blind adjudication option](docs/phase-4-investigations.md#blind-adjudication)
shares only disputed inputs and keeps both original votes private.

The 60 development cases exercise routing, evidence checks, candidate
mapping and benign lookalikes. The event harness checks lease recovery and the protected HTTPS workflow
with simulated empty guidance. The restore drill uses two disposable PostgreSQL
instances to verify encrypted backup recovery, rotated notes, revocation
and stale worker rejection. All three harnesses apply migrations
001 through 015. The RAG harness briefly runs two PostgreSQL and two Qdrant
containers together for a [vector rebuild drill](docs/phase-4-investigations.md#vector-rebuild-drill).
It runs [six extractive trial paths](docs/phase-4-investigations.md#offline-extractive-trials)
with a simulated provider and checks assignment and quota settlement.
It tests interrupted work, citation checks,
private note rotation and recovery, viewer publication, reassignment and draft expiry
with synthetic incidents and policies, PostgreSQL,
Qdrant and local CPU models.
It simulates scanners and guardrail models. See
[the investigation design](docs/phase-4-investigations.md) for limits.

With the event routes registered, signed-in tenant administrators can
read `GET /v1/operations?minutes=60` for queue health, alerts, latency
and usage. See [operations metrics](docs/phase-4-investigations.md#operations)
for windows, retention and accounting boundaries.

[Note key rotation](docs/phase-4-investigations.md#note-key-rotation)
uses a separate maintenance identity. The [operations inbox](docs/phase-4-investigations.md#operations-inbox)
requires a running monitor. Both are opt-in. The integration checks use
disposable services, temporary keys and synthetic data.

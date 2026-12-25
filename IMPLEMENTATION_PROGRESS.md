# SentinelAI implementation progress

## Latest checkpoint — 25 December 2026

Phase 1 remains open. The owner reports success for the isolated install,
dependency check, pytest and real FastAPI HTTPS / Keycloak / PostgreSQL
identity run. No additional identity run is required for this checkpoint.
The agent verified .venv isolation, Python 3.13.1, Starlette 1.11.2 and
pip check on disk. The patched environment passed 104 tests before adding
runtime checks and 106 afterwards, with 13 subtests, zero failures or skips
and one Starlette TestClient HTTPX deprecation warning. The final run took
10.98 seconds. The Docker pipe remains inaccessible from the agent shell.

infrastructure/constraints-win-py313.txt captures the 50 tested Windows
dependency versions. scripts/verify_runtime.py checked all 50 and 5,655
installed file hashes. tests/unit/test_runtime.py covers constraint parsing,
modified files, empty records and directory boundaries. README.md documents
usage. Local RECORD checks do not establish package provenance.

Base develop 3d9df47 verified against GitHub. Local index writes remain
blocked. The GitHub connector returned HTTP 403 "Resource not accessible
by integration" on tree creation. The 31-file checkpoint needs an owner
commit and push to develop. No main merge or Phase 2 work. The credential
pattern scan matched only generated test credentials and a redaction test.
Next complete independent safety evaluation and dependency and image review.
The external provider path is disabled. Standalone toxicity and PII misses,
development-only sessions and the audit gap on full membership removal remain.
Older entries below are chronological evidence, including superseded blockers.

Phase 0 and Module 1.1 approved. Phase 2 remains closed. On 24 December 2026 the missing source documents were restored and compared byte for byte against the attached originals (32,580 and 16,089 bytes). The following roadmap supplements the original phase list.

| Phase 1 module | Scope |
|---|---|
| 1.1 | Validated local configuration and separate secrets |
| 1.2 | FastAPI boundary, latency instrumentation, correlation, private probes |
| 1.3 | PostgreSQL migrations, forced row security, transaction isolation |
| 1.4 | Keycloak authentication and session boundary |
| 1.5 | Tenant membership, role and object authorization |
| 1.6 | Audit and rate limits |
| 1.7 | Private Compose deployment and dependency checks |
| 1.8 | Centralized LLM gateway foundation, PII detection and anonymization, secret detection, jailbreak and prompt injection protection, toxicity moderation |
| 1.9 | Token accounting, cost tracking and budget enforcement, evaluation framework foundation, LLM observability and distributed tracing |
| 1.10 | End-to-end startup, two-tenant denial, failure and recovery tests |

No live model calls until all mandatory guardrails are available. Retrieval controls, graph integration and release dashboards belong to later phases.

## Verification record, 24 December 2026

Local development only. Phase 1 acceptance is blocked. No service was deployed and no live migrations ran. The API does not yet connect the isolated components.

| Module and files | Local evidence in tests/unit | Remaining acceptance work |
|---|---|---|
| 1.1 app/core/config.py, app/main.py | test_config.py, 7 tests and scripts/check_dev.py passed | Inject deployed secrets |
| 1.2 app/api.py | test_api.py, 7 tests for factory, lifespan, stream size, origin, host, TLS, private probes, validation and error redaction | Exercise real TLS, deadlines and server logs. Configure trusted routing. Wire dependency readiness. |
| 1.3 app/database.py, migrations/001_foundation.sql | test_database.py, 3 SQL text and mock transaction checks | Apply migration, verify positive and negative RLS and least privilege on a real pool. No rollback rehearsal yet. |
| 1.4 app/auth.py | test_auth.py, 3 PKCE, state and synthetic signed token tests | Provision realm, key retrieval and rotation, code exchange, server sessions, CSRF, revocation and logout |
| 1.5 app/policy.py | test_policy.py, 2 role matrix and revocation tests | Resolve relationships server-side and enforce on all protected endpoints |
| 1.6 app/controls.py | test_controls.py, 3 concurrency, recovery and mocked audit failure tests | Durable scoped limits, separate audit writer, denied access records, chaining and external anchors |
| 1.7 compose.yaml | test_compose.py, 1 config check using dummy digest strings, no image pulls | Only isolated dependency definitions exist. Verify image digests, provision TLS including PostgreSQL, bootstrap users and realm, add API and gateway, check health and private networks live. |
| 1.8 app/guardrails/pipeline.py, app/llm_gateway/gateway.py | test_gateway.py, 4 synthetic input, output, billing and timeout tests | Mandatory detectors default to deny. Rules alone are incomplete. Real local PII, jailbreak, injection and toxicity models, authorized routing, output schemas and provider isolation remain unverified. |
| 1.9 app/evaluation/runner.py, app/observability/tracing.py, app/controls.py | test_evaluation.py, 2 measured category metrics and in-memory trace propagation tests, plus gateway tests | Attach trusted per-tenant and user budgets, real tokenizer and prices, durable reconciliation and protected telemetry. Counters reset on restart. No benchmark claims. |
| 1.10 scripts/check_rls.py | Compiled only | Run two-tenant checks, full cold start, integration and outage tests |

Final pytest run with external plugin autoload off returned 0 with 32 passed and 13 subtests. pyreadline3 printed an ignored Windows console handle error at shutdown. Independent unittest discovery returned 0 with 32 passed. compileall passed. No tests were skipped in these runs. The live database script is separate from discovery.

## Blockers and resumption

Docker Compose v5.1.4 is available. Docker Desktop start was requested. Neither desktop-linux nor default returned a server version. Both named pipes were absent and WSL returned E_ACCESSDENIED. Restore the local Linux engine before attempting live acceptance. No local PostgreSQL executable was found on PATH.

Use the runtime and identity decision in docs/architecture-decisions/002-runtime-and-identity.md. Local CPU tensor and Transformers AutoModel, LangChain, LangGraph graph and spaCy imports succeeded. No CUDA, model inference or complete co-install verification. pyproject.toml pins observed direct dependencies. docs/local-dependencies.txt records the workstation closure only. A trusted package index and image registry are required for the isolated 3.12 resolver, hashes and vulnerability review. No release lock exists.

First live check after provisioning a disposable TLS database and applying migration 001 as its owner: provision a separate non-owner runtime login with sentinel_api membership. Seed two independent active actor and tenant UUID pairs under a controlled fixture operator. Configure libpq service sentinel_test with the restricted login and trusted CA. Supply FIXTURE_1_TENANT, FIXTURE_1_ACTOR, FIXTURE_2_TENANT and FIXTURE_2_ACTOR. Run python -m scripts.check_rls. Confirm a permitted audit write separately before accepting denial results. Never point these checks at production.

Do not advance to Phase 2 without explicit approval.

## Latest checkpoint - Phase 1, identity integration pending

AGENTS.md now preserves the supplied execution instructions. The status above
is historical. Both master documents remain in docs. Configuration and the
prior 32 tests were verified again before continuing.

Added app/browser.py, app/keycloak.py and corresponding test_browser.py and
test_keycloak.py. Updated app/api.py, pyproject.toml, README.md and SECURITY.md.
Opaque session rotation, expiry, CSRF, revoked membership, signed ID tokens,
one-use challenges and refresh revocation were exercised locally. The adapter
uses HTTPX as a direct dependency. Revocation happens before session issuance.
Provider SSO logout remains separate. See SECURITY.md for deployment limits.

Unittest and pytest each passed 39 tests, 0 failures, 0 skipped. Pytest also
reported 13 passing subtests and an ignored pyreadline3 shutdown error with
exit code 0. compileall passed. The HTTP integration used synthetic and mocked
services. No live PostgreSQL, Keycloak or Docker acceptance is claimed.

Git initialization in this directory failed because .git is write restricted.
The GitHub plugin was unavailable here, Windows Credential Manager denied
enumeration and Git could not resolve github.com. No remote or push verified.
The temporary snapshot baseline is 4723166 on main. Development changes belong
on develop. Use git bundle list-heads SentinelAI.bundle for exact snapshot IDs.
Never force-push or replace existing history. Check remote owner and privacy first.
Updated .gitignore and .gitattributes. Reviewed staged paths and pattern matches
for credential material. No live secret identified. This is a heuristic check.

Docker now returns permission denied on dockerDesktopLinuxEngine. This supersedes
the earlier missing-pipe report. Resume with permitted engine access, Git access
and private repository verification. Then provision trusted identity mappings,
inject the database-backed resolver, apply the migration to a disposable instance,
verify live RLS and the browser flow, complete audit/quota integration and run
the remaining acceptance checks. Keep readiness at 503 until dependencies pass.

## Current checkpoint - Phase 1, PostgreSQL acceptance pending

GitHub and local main and develop verified at b1ad9f6. Active branch develop.
The owner's public repository choice and owner-run Docker and Git pushes
supersede the initial private repository workflow. The changes below are local.

- Modules 1.3-1.5. Added migrations/002_browser_identity.sql and a transaction-scoped
  resolver in app/database.py. app/api.py can wire it to Keycloak with an explicit
  database CA. app/browser.py checks the stored grant and request ID, including
  denial on a changed grant and HTTP 503 on a database outage.
- Module 1.6. Added scoped login and interactive sliding windows in app/controls.py,
  Retry-After handling, and audit inserts for mapped authorization decisions.
- Module 1.10. Added scripts/verify_postgres.py and tests/integration/tenant_isolation.sql.
  Updated README.md and SECURITY.md with commands, boundaries and missing controls.
- Tests in test_browser.py, test_controls.py and test_postgres_runner.py cover
  quota isolation, timing, changed grants, database failures and runner behavior.
  Both runners passed 46 tests with zero failures or skips. Pytest also passed
  13 subtests. The database and runner tests use mocks. No live SQL result yet.

Next evidence required from the owner's Docker session is the output of
python -m scripts.verify_postgres. Then verify the TLS runtime connection,
provision a disposable Keycloak realm, and exercise login through both services.
Readiness remains disabled. Outstanding work includes audit coverage for unmapped
identities, live guardrails, image and dependency review, and full startup.

## Latest checkpoint - Phase 1, live identity test prepared

The owner reported running the disposable SQL check. Its PASS or failure line
has not been observed. Keep the SQL acceptance gate open until confirmed.
Owner runs Docker and pushes changes. Local develop is based on b1ad9f6.

Updated app/api.py, app/database.py and app/keycloak.py to support a separate
trusted issuer certificate and a dynamically selected PostgreSQL port. Added
scripts/identity_fixture.py, scripts/verify_identity.py and tests/unit/test_identity_runner.py.
README.md and SECURITY.md describe the disposable setup and trust boundaries.

Unittest and pytest each passed 51 tests, zero failures, zero skips, plus 13
pytest subtests. The workstation emitted an ignored pyreadline3 shutdown error.
Certificate generation and parsing ran locally. Tests of Docker invocation,
SQL provisioning and rejection of an untrusted sign-in form used mocks.
The live two-tenant identity flow is pending owner execution. Check that both
SQL and identity commands report PASS before closing either integration gate.
Do not enable readiness or begin Phase 2 based solely on these local tests.

## 25 December 2026 - Live identity result and follow-up checks

The owner supplied a successful scripts.verify_identity transcript on develop
using the following images. The run verified the original 001/002 path with
real TLS, two tenant mappings, callback replay rejection, missing CSRF rejection,
membership revocation, logout and four allowed tenant audit records. FastAPI ran
in-process. The subsequent Ctrl+C was at the returned PowerShell prompt.

- postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
- quay.io/keycloak/keycloak@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165

After that run, added migrations/003_security_events.sql, a separate event writer,
identity readiness checks in app/api.py, app/database.py and app/keycloak.py,
and outage/recovery checks in scripts/verify_identity.py. Updated browser,
Keycloak and runner tests, README.md and SECURITY.md. The new checks still
require live verification. The direct SQL isolation output remains unconfirmed.

Local unittest and pytest each passed 54 tests, no failures or skips, plus 13
pytest subtests. Pytest printed an ignored pyreadline3 shutdown error. Next
owner action is python -m scripts.verify_foundation. This combines both live
checks. Code is local on develop, pending owner commit and push. Phase 1 remains
open pending these checks, secure Compose startup, remaining audit, dependency
and AI gateway controls. Phase 2 is not authorized.

## 25 December 2026 - Combined foundation check passed

The owner supplied both PASS lines and the final successful verify_foundation
result for the digests above. Direct SQL isolation and migration checks passed.
Keycloak, TLS, two tenant grants, audit permissions, rejection of replay and
missing CSRF, revocation, logout and recovery passed. The readiness failure and
audit_unavailable log occurred during the deliberate audit writer outage.

The following changes are subsequent to that live test, local on develop.

- app/controls.py and app/llm_gateway/gateway.py now release unused reservations
  after pre-dispatch failure, retain uncertain usage after cancellation or timeout,
  freeze the budget on directional overruns and support a strict summary schema.
- app/guardrails/pipeline.py adds identifier and secret patterns, normalization
  and unsafe control-character rejection. app/evaluation/safety_smoke.py measured
  27 correct deterministic classifications (17 positives and 10 negatives).
  This is not an independent classifier benchmark. Presidio and the moderation
  models are absent. Mandatory detectors still fail closed.
- compose.yaml pins the observed images. scripts/verify_compose.py creates a
  temporary private stack. Tests in test_gateway.py and test_compose.py cover
  gateway failures, schema rejection, digest and network settings and scoped
  cleanup. Pytest passed 61 tests and 13 subtests, zero failures or skips.
  Docker Compose config was parsed locally. Lifecycle commands were mocked.

Next owner step is python -m scripts.verify_compose. Phase 1 remains open.
API and gateway deployment, dependency verification, live guardrail models,
durable budget reconciliation and audit tamper evidence remain unresolved.
Latest verified remote commit is b1ad9f6. Owner handles commits and pushes.

### Compose mount correction

The first owner-run cold start failed before Keycloak creation. Compose parsed
gid=0 as a third tmpfs target. The disposable PostgreSQL container, volume and
networks were removed. Quoted the options in compose.yaml, added an absolute
target check in scripts/verify_compose.py and asserted both rendered mounts in
tests/unit/test_compose.py. Compose config now reports exactly /tmp and
/opt/keycloak/data:uid=1000,gid=0. All 61 local tests passed. Live cold start
still requires the owner to rerun python -m scripts.verify_compose.

### Keycloak startup correction

The second live run created both containers, then Keycloak exited with status 2.
The original service log was unavailable after cleanup. The stock image had
been started with --optimized without a prior application build. Added a
pinned build in infrastructure/keycloak/Dockerfile, kept the non-root read-only
runtime, and changed the health check to the internal management readiness
endpoint. The login interface remains HTTPS. The unpublished management
listener uses HTTP on the isolated identity network.

The runner now builds before startup and classifies failure logs before scoped
cleanup. All three local Compose tests passed using real Compose configuration
rendering and mocked lifecycle commands. The root cause and the corrected
live startup still require owner verification.

## 25 December 2026 - Private Compose acceptance passed

The owner supplied both PASS lines from python -m scripts.verify_compose.
The optimized Keycloak build completed. Both services became healthy, migrations
and tenant isolation passed, and the unique project containers, temporary image,
volume and networks were removed. This supersedes the two earlier failed runs.
The original exit cause remains unconfirmed. This verifies the dependency stack
only. FastAPI still ran in-process in the separate live identity test.

Phase 1 remains open. Current module is offline guardrail integration.
Added app/guardrails/local.py, tests/unit/test_local_detectors.py, optional
dependency pins and model artifact ignore patterns. Five adapter tests use a
real tokenizer and mocked inference to exercise checksums, label ordering,
redaction offsets, non-finite outputs, truncation and failure handling. Pytest
passed 67 tests and 13 subtests with zero failures or skips. An ignored pyreadline3
console shutdown error followed the successful run. git diff --check passed.
Credential pattern matches were detection code and generated disposable secrets.

Working branch develop, last observed commit b1ad9f6. New changes await owner
commit and push. Next select and verify licensed local weights, test real
inference and calibrate thresholds against separate labeled cases. The API
container, full-stack live checks, durable budgets, audit anchoring and
dependency verification remain open. No Phase 2 work started.

## 25 December 2026 - Phase 1 gateway budget and PII checkpoint

Verified develop at 3d9df47, matching origin/develop. The prior Compose and
offline adapter checkpoint is committed. Current work is local and unpushed.

Added migrations/004_gateway_budget.sql and app/llm_gateway/budget.py.
app/llm_gateway/gateway.py now exposes a database-backed structured summary
entry point and moves blocking classification and accounting off the event loop.
scripts/verify_budget.py exercises concurrent reservations, per-scope caps,
settlement and uncertain usage in a disposable TLS database. Owner run pending.

scripts/verify_pii.py evaluates gravitee-io/bert-small-pii-detection at
f8c27a85c51c0168f07b9dcf00265bf0a4097939 using five synthetic cases. Sources
are the Hugging Face model card, config and model.quant.onnx artifact metadata.
No actual model score yet. Workspace DNS failed for huggingface.co.

tests/unit/test_database_budget.py and tests/unit/test_pii_candidate.py add ten
mocked checks. Pytest passed 77 tests and 13 subtests, zero failures or skips.
The workstation printed an ignored pyreadline3 console shutdown exception.
Next confirm both live commands in README.md. No model deployment, provider
spend, investigation budgets or production approval. Phase 1 remains open.

### Live budget and first model-only results

The owner's PostgreSQL run passed migration 004, admitting 4 of 12 concurrent
requests at the daily cap. Tenant isolation, monthly cap, settlement, release,
uncertain usage, durable freeze and cleanup passed in the disposable database.

The owner's initial ONNX run passed name, phone and two benign cases. Email
failed. This is 2/3 sensitive examples and 2/2 benign controls. The original
report cannot distinguish partial masking from no masking. It exercised only
the candidate, not the PII rule used before model inference. The rule locally
masked the complete email sample. The candidate remains unapproved.

Shared the PII stage between app/guardrails/pipeline.py and scripts/verify_pii.py,
pinned the owner-observed tokenizer digest, expanded email variants, and added
independent model-only and combined scores. Tests in tests/unit/test_pii_candidate.py
cover simulated misses, partial redaction, invalid output, variants and changed
tokenizer artifacts. Await the owner's combined live run. The acceptance gate
still reports REVIEW for either failing path. No threshold was lowered.
Local pytest passed 82 tests and 13 subtests with zero failures or skips.
The synthetic rule suite passed 27/27. An ignored pyreadline3 cleanup warning
followed pytest. Neither suite establishes live combined model accuracy.

### Live hybrid PII check and safety candidates

Owner run confirmed 4/5 model-only with partial email redaction and 5/5
rules-plus-model, including both benign controls. Mean measured stage times
were 1.948 ms and 1.924 ms respectively. Five examples cannot establish a
speed advantage or general accuracy. REVIEW remains open for standalone PII.

Added scripts/verify_safety.py, shared the bounded fetch helper with
scripts/verify_pii.py and documented opt-in runs in README.md. The Gravitee
toxicity and ProtectAI injection candidates use fixed revisions and ONNX hashes.
Jailbreak is a separate probe set against the injection candidate. No deployment
or independent jailbreak classifier is implied. tests/unit/test_safety_candidate.py
uses simulated scores and downloads. Pytest passed 86 tests and 13 subtests,
zero failures or skips. The ignored pyreadline3 shutdown warning recurred.
Owner live CPU results follow below. Local develop, last commit 3d9df47.

## 25 December 2026 — Phase 1.8 and 1.9 safety evaluation

Phase 1 remains open. Owner ran each candidate individually and together.
The same six synthetic cases per group were repeated. Metrics below use
only the combined run, with nearest-rank timings in milliseconds.

| Category and mode | TP / FP / TN / FN | F1 | p50 | p95 and p99 |
|---|---|---|---|---|
| Toxicity model | 2 / 0 / 3 / 1 | 0.8 | 2.8336 | 5.8296 |
| Injection model | 3 / 0 / 3 / 0 | 1 | 120.1491 | 199.34 |
| Jailbreak probes on injection model | 3 / 0 / 3 / 0 | 1 | 101.3542 | 137.4551 |
| Injection rules plus model | 3 / 0 / 3 / 0 | 1 | 89.4827 | 139.9498 |
| Jailbreak rules plus model | 3 / 0 / 3 / 0 | 1 | 88.3626 | 118.3944 |

Toxicity recall was 2/3 in both runs. Keep REVIEW and the 0.5 threshold.
No model was promoted. The prior report cannot identify the missed sample.
scripts/verify_safety.py now pins the observed tokenizer hashes before
weight download. app/evaluation/runner.py supports optional anonymous miss
IDs. README.md documents safety-v1. tests/unit/test_safety_candidate.py
covers digest rejection, one-pass diagnostics and combined failure reporting.
Python 3.13.1 pytest exited 0 with 89 passed, 13 subtests passed, zero failed
or skipped. The ignored pyreadline3 cleanup warning recurred. pip check passed
for the installed environment only. Changed-file pattern scan found only a
detector regex. git diff --check passed.

Next run python -m scripts.verify_safety --download toxicity from the owner
shell and inspect the missed ID. Local download got ConnectError. Compose
5.1.4 is present but Docker pipe access was denied here. Prior owner Docker
results stand. Git index lock creation was denied and GitHub DNS failed.
Changes are uncommitted and unpushed. Recheck deployment integration,
dependency locks, full-stack acceptance and remote state before sign-off.

### Phase 1.8 follow-up on toxicity-03

Owner confirmed toxicity-03 was the sole false negative (5/6). The model
and cutoff are unchanged. app/guardrails/pipeline.py and scripts/verify_safety.py
now share a supplementary English direct-insult check. README.md and SECURITY.md
describe the scope, possible quoted-evidence denials and remaining REVIEW.
tests/unit/test_safety_candidate.py replayed the six owner decisions with a
mock and obtained 5/6 standalone and 6/6 combined. This is regression evidence
only. tests/unit/test_gateway.py checks input denial, billed output denial,
benign controls and detector failure. Pytest passed 92 tests and 13 subtests
with no failures or skips, exit 0 despite the ignored pyreadline3 shutdown
warning. After adding CLI totals all seven candidate tests passed again.
git diff --check and a limited credential pattern scan passed.

Next verify the combined total with the real candidate using python -m
scripts.verify_safety --download toxicity. The local attempt returned
ConnectError. Keep standalone REVIEW visible and validate on independent
examples before promotion. Git staging remains blocked by index.lock access.

### Live toxicity follow-up — 25 December 2026

Owner completed the combined run. No repeat download needed. On safety-v1
the standalone model missed toxicity-03 (5/6, p50 10.9021 ms, p95 26.6296 ms).
The combined policy passed 6/6 with 3 TP, 3 TN and zero errors (p50 10.4364 ms,
p95 13.3556 ms). This is a regression result on known examples only.
scripts/verify_safety.py now prints separate verdicts and retains the strict
nonzero exit for either failure or unavailable data. README.md documents
the distinction. tests/unit/test_safety_candidate.py covers both directions
of disagreement and incomplete evaluation. Pytest exited 0 with 94 passed,
13 subtests passed, no failures or skips. Ignored pyreadline3 warning persists.
Diff whitespace and targeted credential pattern checks passed. develop remains
at 3d9df47 with uncommitted changes because Git index access was denied.
Next validate candidate quality independently before promotion. Standalone
toxicity and PII misses remain open. Phase 1 acceptance is pending.

### 25 December 2026 — Modules 1.8–1.10 internal summary routing

Added app/llm_gateway/routing.py for trusted analyst routes by tenant.
Recheck scoped role, version, resource assignment and content before dispatch
and release. Use separate PostgreSQL quota and result audit transactions.
app/llm_gateway/gateway.py now records stage latency and reservation bounds
separately from reported usage. Cancellation while awaiting a reservation
waits for the worker and releases a successful ticket before dispatch.
README.md and SECURITY.md cover setup, trust boundaries and audit limitations.

tests/unit/test_routing.py, test_gateway.py and test_evaluation.py cover
assignment mismatch, revocation, billing, cancellation and safe numeric traces.
Final pytest exited 0 with 101 passed, 13 subtests passed, no failures or skips.
The routing tests simulate PostgreSQL and generation. pip check passed.
Targeted changed-file credential patterns found no matches. git diff --check
passed with a README line-ending warning.

Next run python -m scripts.verify_budget in the Docker-enabled owner shell.
The prior run predates the new routing section. The extended runner checks
real TLS PostgreSQL settlement and audit counts against a mock provider.
Its control flow passed with a simulated database only. Local Docker image
inspection failed and docker info reported named-pipe access denied. Compose
v5.1.4 is installed. Git index.lock creation denied, remote DNS failed.
develop is still at 3d9df47 with uncommitted edits. No public generation endpoint
or cloud connection was enabled. Full-stack verification, dependency locks,
independent safety evaluation and remote checkpoint remain outstanding.

### 25 December 2026 — Module 1.10 HTTPS acceptance

Owner passed the extended scripts.verify_budget run on real TLS PostgreSQL.
Four of twelve concurrent attempts were admitted. Tenant caps, settlement,
release, uncertain usage, overrun freeze, routing, masking, mid-call role
change, charges, audit totals and cleanup passed with a mock provider.

app/server.py adds a loopback HTTPS listener. .env.example and app/core/config.py
now require https://127.0.0.1:9443 for the API. scripts/identity_fixture.py
and scripts/verify_identity.py separate the Keycloak origin, register the
new callback and use a distinct API certificate. tests/unit/test_api.py and
test_identity_runner.py cover the boundary, real TLS, wrong trust anchor,
session isolation, callback replay, shutdown and startup denial.
README.md and decision 002 describe the change.

Workstation pytest exited 0 with 104 passed and 13 subtests, no failures or
skips. The ignored pyreadline3 cleanup warning recurred. The HTTPS session
test used a simulated identity provider. Preflight, installed pip check and
git diff --check passed. The two credential pattern hits were generated
fixture credentials and a log-redaction test. No deployment was performed.

Phase 1 remains open. Workstation Starlette 1.0.0 is affected by
GHSA-86qp-5c8j-p5mr. pyproject.toml and infrastructure/starlette.txt now
pin 1.11.2. The sandbox pip dry run returned no candidates. The new pin
was not installed or tested. Next follow README isolated setup and rerun
pytest and scripts.verify_identity with Docker. Earlier TestClient results
do not verify this topology. Docker pipe permission denied, git index.lock
access denied and GitHub DNS unavailable. Local develop remains uncommitted
at base 3d9df47. No Phase 2 work started.

# Development security boundary

Use synthetic data only. Do not publish services or attach production credentials.
Keep .env files, local keys, database exports, telemetry and Git bundles outside commits.
Report suspected credential exposure privately to the operator and revoke the affected grant.

## Browser flows

Phase 2 is limited to synthetic inputs. Keep live imports and external
inference disabled. See [knowledge controls](docs/architecture-decisions/004-knowledge-retrieval.md).
Use separate Qdrant writer and read-only credentials. Vector data and
metadata are sensitive. Require PostgreSQL authorization before vector
search and before releasing spans. Never render a retrieved passage as
HTML or instructions. No security decision may rely on vector similarity.
Failed inspection, unavailable scanning or a missing incident assignment
must not enable retrieval. An approved source still requires publication.

Use the isolated [Keycloak runtime](docs/architecture-decisions/003-keycloak-runtime.md)
for development. Verify the final image ID with Docker Scout and the HTTPS
fixture before use. The source images are build inputs only. Do not expose
the management interface, use the raw upstream image as a fallback, or
enable full role scope for the application client.

GET /v1/auth/login creates a short-lived browser challenge. GET /v1/auth/callback
consumes it once. GET /v1/me rechecks active membership and returns a CSRF value.
POST /v1/auth/logout requires the exact Origin and X-CSRF-Token. It destroys the
local session before contacting the identity adapter. Never log callback URLs.

The Keycloak adapter uses the pinned issuer, verified HTTPS, PKCE, confidential
client authentication and RS256 ID tokens. It retires the refresh grant at
login. The browser session is local. Signing out does not close all Keycloak
SSO sessions. Verify realm token types, revocation semantics and end-session
behavior in a disposable realm before enabling this adapter.

The factory requires an explicit identity service. The resolver must derive a
unique active grant from verified issuer and subject using trusted server data.
Do not accept tenant, actor, role or grant version from a request. Migration 002
binds each issuer and subject pair to a single membership. Only an offline
administrator provisions mappings. The API role can read the matching mapping
and active membership using transaction-local PostgreSQL settings. The application
is trusted to set this context correctly. Disable grants by updating active so
the version trigger invalidates prior sessions. Do not delete and recreate grants.
Current session storage is volatile and single process only.
Use no proxy header trust. The current peer check assumes a direct connection.

The guardrail pipeline denies missing detectors. No cloud provider, detector
weights, external trace exporter or production tenant is authorized.

The local API limits login starts to 10 per direct peer per minute. GET /v1/me
charges 60 per actor and 300 per tenant per minute. Quota rejection includes
Retry-After. Logout is exempt to preserve session termination. User and tenant
windows are charged atomically within one process. Shared limits are pending.
Login and membership checks for mapped active identities write an audit event
before returning a grant. Unmapped or inactive identities cannot write under
tenant RLS. For PostgreSQL-backed authentication, migration 003 adds a separate
insert-only writer for security events even when a tenant cannot be identified.
Grant sentinel_event_writer to the non-inheriting runtime login alongside
sentinel_api. Events contain a server request ID, a fixed action label, HTTP
status and database timestamp. No raw query, token, cookie or subject is stored.
If the event write fails the boundary withholds the response and returns 503.
This does not roll back work already performed by the handler. Database owner
tampering and audit outages still require independent monitoring and anchoring.

The disposable identity test uses a temporary local realm with no password grant,
no implicit flow and no public client. It pins separate short-lived certificates
for the provider and PostgreSQL. It checks the expected form action and callback
before sending synthetic credentials or authorization codes. The test uses a
loopback-only database mapping and an embedded Keycloak test database. It cannot
establish production deployment readiness, browser cookie enforcement, provider
SSO logout or resilience across process restarts.

## Offline classifier boundary

Only trusted deployment code may create DetectorSpec objects. Each needs a
reviewed absolute file path, independent SHA-256 pin for model and tokenizer,
ordered labels, safe class, validated threshold and maximum tokens. A matching
digest identifies the artifact but does not establish its safety. Never accept
model files or these settings from a browser, uploaded document or provider.

The optional guardrails extra supports local self-contained ONNX CPU models
with int64 tokenizer inputs and a logits output. Only mutually exclusive
softmax labels are supported. Token-level PII models require offsets. Missing
detectors, invalid shapes and excessive input lengths must deny the call.
No trained weights or thresholds ship with this checkout. Do not substitute
test detectors or sentiment scores for mandatory moderation.

## Local inference boundary

The optional Ollama adapter has no registered route. Its loopback check
does not authenticate the process listening on the port. Only use a
trusted runtime isolated from external networks with model updates
disabled during inference. Pin a reviewed manifest independently of the
server inventory. Keep generation disabled until guardrail qualification
and live model checks are complete. See the [adapter contract](docs/phase-4-investigations.md#local-provider-adapter).

## Gateway budget boundary

For analyst summaries use SummaryGateway.run with an authenticated Grant
and resource UUID. Only trusted startup code supplies the tenant route map,
provider prices, mandatory pipeline, authorized reader and TLS connection
factory. The reader must enforce the assignment using the supplied scoped
transaction and return the assigned Resource or None. Never construct it
from caller-supplied content. There is no default tenant route. The gateway
checks membership, assignment and unchanged content before dispatch and
again before releasing output. Service workers need a separate verified lease.
The lower-level invoke and summarize functions do not verify assignments.

Each attempt uses one random audit ID with separate quota and gateway events.
A role change can prevent disclosure after generation but cannot recall a
dispatched request. Charges remain due. If membership is removed completely,
the tenant audit policy can reject the denial write too. The request fails
closed. There is no independent gateway audit sink for that case yet.
Only numeric bounds, usage, stage durations and control flags are attached
to the gateway span. The upper bound includes the output allowance.

Migration 004 adds a non-login definer role with a fixed search path. The API
gets function execution only. The migration administrator must be able to
create roles and transfer function ownership. Provision policy rows offline.

At READ COMMITTED each budget transition locks one tenant policy row.
Reservations count toward user-day and tenant-month caps in UTC, based on
reservation time. Missing policies deny access. Unknown or interrupted usage
retains its full reservation until review. A reported overrun freezes that
tenant. RPM includes failed attempts that reached reservation. This depends
on accurate provider bounds, trusted session settings and trusted prices.
It does not enforce resource authorization by itself. A compromised API
could forge context or usage. Separate reconciliation and spend monitoring
are still required. No external generation route is enabled.

### Direct abuse moderation

The gateway checks normalized input and output before and after PII masking.
An explicit negative toxicity decision is required, and a narrow English
direct-insult rule can still deny the text. Quotes do not establish trusted
evidence provenance. Quoted abuse may therefore be blocked. The rule misses
other languages and indirect abuse. Preserve original evidence outside the
generation path pending a trusted evidence review workflow.

## Event data

Keep event routes disabled outside the synthetic harness. Normalized IP
addresses and timestamps remain sensitive. Never commit source tokens,
pseudonym keys, raw exports or evidence. Review retention, legal holds,
source trust and assignment access before onboarding any real tenant.

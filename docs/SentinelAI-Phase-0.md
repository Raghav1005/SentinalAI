# SentinelAI | Phase 0 architecture and security review

**24 December 2026 · Design revision 0.1 · Awaiting owner approval**

**Decision requested** — Authorize only the secure foundation in Phase 1. The first usable investigation should answer a narrow question. When a cluster of failed sign-ins is followed by a success, what happened, what remains uncertain, and what should an analyst check next?

**Evidence status** — The workspace contained the supplied brief and no Git checkout or application source. This document defines proposed behavior. No controls have been implemented, no application tests have run, and no benchmark or price quotes are implied. The brief uses SentinelAI, while the project context says SentinalAI. Use SentinelAI provisionally and confirm before naming packages.

## 1. Product requirements and boundaries

A SOC analyst needs a reproducible record linking a detection to original event IDs, relevant guidance, competing explanations and a signed-in review decision. A viewer needs a restricted, redacted report. Administrators govern permissions and sources. Machines submit data or process bounded jobs. Nobody can trigger changes to infrastructure through the product.

## 2. MVP scope and exclusions

The **investigation MVP** ends at Phase 4 with a protected API and durable human review. Phase 6 adds the operator dashboard and deployment checks. Phase 7 determines pilot readiness. Start with synthetic fixtures and a reviewed MITRE ATT&CK snapshot. No live customer telemetry, remote inference, open uploads, shell, active scanning, automated containment or dynamic tool discovery. No billing, autonomous agents, cross-tenant learning or high-availability claim. Postpone distributed systems until the measured workload demands them.

| Capability | First slice | Subsequent scope and admission condition |
|---|---|---|
| Intelligence | Offline STIX attack-pattern import, version review | NVD JSON CVE records and CISA KEV by CVE ID, OWASP reviewed sections, Sigma safe YAML as reference only. Enable scheduled deltas after connector security tests |
| Private knowledge | Isolated synthetic policy fixture for ACL tests | Policy and historical report text imports after scanner, quarantine, approval, privacy and deletion gates |
| Events | JSON batch, UTF-8 CSV, sanitized Linux authentication samples, exported Windows JSON | Firewall, application, cloud and SIEM adapters require source-specific fixtures and schema versions |
| Detection | Repeated failures, correlated success, access denials, change events | Baselines in shadow mode before enabling anomaly alerts |
| Investigation | One bounded graph per run, references, local model adapter, review | Alternative hosted providers only after explicit data approval |
| Operations | Single host, PostgreSQL jobs, local quotas | Shared limits before replicas, selected streaming or search services only after profiling |

## 3. Functional and non-functional contracts

| ID | Required behavior | Release evidence |
|---|---|---|
| F1 | Bind identity to active membership and object scope on every action including resume | Two tenants, all five roles, revoked grant and stale session tests |
| F2 | Ingest allowlisted, approved versions, preserve hashes and withdraw obsolete content | Import twice, supersede, revoke, verify search and report access |
| F3 | Normalize and redact valid events once per source identity, reject invalid batches atomically | Parser golden files and simultaneous replay |
| F4 | Apply versioned rules in event time and group alerts with immutable evidence | Threshold, delayed arrival, ordering and collision fixtures |
| F5 | Retrieve authorized dense and sparse candidates, fuse and rerank with traceable references | Per-mode ranked IDs plus access decisions |
| F6 | Persist resumable investigations with deterministic risk and validated citations | Crash and replay trace plus unsupported-claim rejection |
| F7 | Record assigned analyst decisions, requests, escalations and notes against a report revision | Review race, expired assignment and audit reconciliation |
| F8 | Expose scoped operational health, audit, incident search and workflow status | UI journey with backend denial checks and sanitized telemetry |

**Proposed pilot targets** — Measure on the hardware in section 17 with ten users, two tenants, 10,000 indexed chunks, warm models and one active investigation. Use a 30-minute run after five minutes of warmup. Record cold starts separately.

- Sustain one event/s with a 20/s burst for 60 seconds. Target p95 under 500 ms for incident reads and under 2 s for 100-event acceptance. Target p95 under 90 s for investigation compute excluding human wait and queue delay. Track queue age separately.
- Require zero unauthorized records returned in the isolation suite, zero accepted fabricated references, zero duplicate incidents on replay and an audit record for every committed mutation. Fail the build on any violation.
- Target 99.5% monthly successful valid requests during pilot service hours, including dependency failures. Single-host downtime can exceed this. Propose RPO 24 h and RTO 8 h pending restore drill.
- Proposed retention from receipt is 30 days for events, 90 days for reports and closed-run checkpoints up to 7 days, 180 days for audit, 30 days for backups. Keep only redacted evidence extracts in reports where authorized. Mark expired evidence unavailable. Reconfirm holds and deletion rules with the data owner before real data.
- UTC timestamps, versioned JSON schemas, keyboard-accessible controls, text labels alongside color, reproducible migrations and model revision records are release requirements.

## 4. High-level design

One codebase with explicit module interfaces. Separate processes allow ingestion, inference and web traffic to have different credentials and resource limits. Start with a single worker. The model cannot initiate any network or database action.

```mermaid
flowchart TD
  U["Analyst browser"] --> G["TLS gateway and FastAPI"]
  I["Identity provider"] <--> G
  S["Ingestion client"] --> G
  G --> P[("PostgreSQL records and jobs")]
  P --> W["Investigation worker"]
  W --> P
  W --> R["Authorized retrieval"]
  R --> Q[("Qdrant indexes")]
  R --> P
  W --> M["Isolated local inference"]
  K["Reviewed source import"] --> P
  K --> Q
```

**Boundary map** — Clients and files are untrusted. The gateway authenticates, limits and validates. Inside the private network each service still authenticates. PostgreSQL owns facts, grants, versions, jobs and decisions. Qdrant is a rebuildable ranking index. A separate importer can write vectors. The investigation worker has read-only search access and narrowly scoped SQL writes. Only the future fetch proxy may reach approved feeds. Browser traffic terminates at the gateway. Never expose database or inference ports publicly.

## 5. Component contracts

| Owner | Input → output | Invariant and failure behavior |
|---|---|---|
| Identity and policy | Validated session or service token → tenant, principal, role, scopes, policy epoch | No membership or stale session means deny. Never take tenant from a request body |
| Event adapter | Bounded bytes + registered source → typed event batch | Reject unknown fields, ambiguous timestamps, invalid IPs, NUL and oversized metadata. Redact before storage |
| Rule engine | Normalized event + versioned policy → matched event IDs and rationale | Rules are pure functions. Unknown rule versions stop processing |
| Correlator | Match + scoped key → incident revision and job | Serialize by tenant and correlation key, recheck under lock, commit atomically |
| Importer | Approved source manifest → staged version and chunk map | Scanner outage leaves quarantine closed. Publish only after point count and hashes reconcile |
| Retriever | Principal scope + validated query → ranked authorized chunk references | Missing permissions or failed validation drops results. Outage yields explicit evidence gap |
| Graph service | Job lease + incident snapshot → verified report revision or escalation | Reject expired lease writes, recheck grants at each boundary |
| Reviewer | Decision + report version → immutable review and transition | Conflict on stale version. Never issue remediation commands |
| Audit and operations | Whitelisted action metadata → append-only event and counters | Required audit write failure rolls back mutation. No request bodies in logs |

### Detection specification, revision 1

Use trusted source mappings for event kinds, never interpret free text as policy. Partition every key by tenant. For each trigger time t count distinct IDs in (t − window, t]. Accept up to two minutes of disorder, recompute affected windows on arrival and send older data to explicit backfill review. A gap greater than 15 minutes starts another episode. Lock and merge overlapping open episodes under the same rule family and key. Preserve prior IDs as aliases and invalidate displaced reports. A rule escalation updates the existing episode.

| Rule | Key and trigger | Base risk |
|---|---|---|
| AUTH-1 | Same normalized user, source IP and destination host, at least 5 failures within 5 min | 35 |
| AUTH-2 | Same key, success strictly after AUTH-1 threshold and within 10 min of threshold | 60 replaces 35 |
| ACCESS-1 | Same user and destination IP, at least 6 denials in 2 min | 35 |
| CHANGE-1 | A trusted audit event grants a privileged role or changes a protected control without matching approved change ID | 55 |
| ACCOUNT-1 | Same account reaches at least 5 previously unseen hosts in 10 min against 14 complete days of history | 40, shadow |
| ACCESS-2 | Same source receives denials on 10 distinct assets in 5 min | 45, shadow |
| RATE-1 | Host and event type count in 5 min exceeds both 50 and historical mean + 4 standard deviations for that time slot over 28 complete days | 30, shadow |

Missing required keys or baseline suppress the affected rule and increment a coverage counter. A missing change registry produces “approval unknown” for review. Shadow matches produce evaluation records only. False-positive disposition requires reason, analyst and revision. Any suppression requires administrator approval, narrow scope, expiry and an audit trail.

**Risk** = min(100, highest applicable base + criticality adjustment + corroboration). Asset tiers ordinary, important and critical add 0, 10 and 20. Unknown tier adds 0 with an explicit gap. An independent trusted sensor confirming the same action within five minutes adds 10 once. Low 0–29, medium 30–49, high 50–74, critical 75–100. Confidence in the threat hypothesis stays low with unresolved contradictions or missing key context, medium for one complete coherent source and high only with independent corroboration and no conflicts. These weights are provisional, not probabilities.

**Worked example** — Five failures at 10:00 through 10:04 UTC followed by success at 10:06 on an important host yield one incident, six event links and score 70 (high). A documented password reset may explain the sequence. Retain that counterevidence and lower confidence. Suggest checking reset records and confirming the login with the user. A verified ATT&CK reference can contextualize the pattern but cannot prove compromise.
## 6. Data flows and failure paths

### Identity, intake and detection

```mermaid
flowchart TD
  A["Browser code flow or service credential"] --> B{"Issuer, scope and membership valid?"}
  B -->|No| C["Deny and audit"]
  B -->|Yes| D["Bound request and check object access"]
  D --> E{"Schema, scan and redaction pass?"}
  E -->|No| F["Reject batch or quarantine file"]
  E -->|Yes| G[("Events and detection jobs in one commit")]
  G --> H["Lease job and evaluate rules"]
  H --> I{"Threshold reached?"}
  I -->|No| J["Record completion"]
  I -->|Yes| K[("Episode, evidence, audit and run job")]
```

The browser uses authorization code with PKCE, state and nonce, exact registered redirects and a server-side session. Validate signature with pinned issuer metadata, allowed algorithms, audience, expiry and token type. Rotate session IDs on login. Store only opaque Secure, HttpOnly, SameSite=Lax cookies. Check Origin and a session-bound CSRF token on unsafe methods. Proposed idle limit 15 min, absolute 8 h. Keep refresh tokens encrypted server-side with rotation and family revocation on reuse, or require reauthentication if rotation is unavailable. Logout revokes the server session and provider grant where supported. Delegate MFA, recovery, lockout and password policy to the selected IdP. No local passwords. Service principals use short-lived audience-bound access tokens and separate scopes.

### Knowledge supply chain

```mermaid
flowchart TD
  A["Approved snapshot or scheduled delta"] --> B["Quarantine, cap and scan"]
  B --> C{"Valid type, source, hash and schema?"}
  C -->|No| D["Isolate and record reason"]
  C -->|Yes| E["Parse, redact, compare and flag instructions"]
  E --> F{"Independent reviewer accepts version?"}
  F -->|No| D
  F -->|Yes| G["Chunk and embed in staging"]
  G --> H[("Upsert immutable Qdrant points")]
  H --> I{"Manifest matches?"}
  I -->|Yes| J[("Activate SQL version and cursor")]
  I -->|No| K["Retry or discard staging"]
  J --> L["Retire previous points"]
```

Use offline manifests first. Future daily sync uses a source-specific cursor with overlap and content deduplication. Only configured HTTPS hosts, paths and ports via egress proxy. Reject redirects, private, reserved and link-local destinations across IPv4 and IPv6. Validate all DNS answers and pin the validated connection with TLS hostname checks. No user-supplied fetch URLs. Uploaded text capped at 5 MiB, reject archives, embedded objects and executable types. Larger official datasets use an isolated streaming importer with a separate reviewed manifest limit. No unsafe YAML constructors or remote references. Reviewer must differ from submitter. Public changes require a platform curator grant outside tenant administration.

### Investigation, review and lifecycle

```mermaid
flowchart TD
  A["Lease run and validate scope"] --> B["Read scoped events and retrieve candidate IDs"]
  B --> C["Recheck SQL grants and fetch authorized text"]
  C --> D["Build bounded context and propose claims"]
  D --> E{"Verify facts, citations and grant epoch"}
  E -->|Insufficient| F["Retry once or escalate with gaps"]
  E -->|Supported| G[("Immutable report and review checkpoint")]
  F --> G
  G --> H["Authorized analyst reviews current revision"]
  H --> I{"Decision"}
  I -->|Investigate| J["Create linked run"]
  I -->|Approve, reject or escalate| K["Save decision and audit only"]
  G --> L["Authorized read with fresh ACL check"]
```

On revocation increment the policy epoch in SQL first. Deny stale runs and affected report sections immediately, cancel in-flight work where possible, then remove vectors and derived artifacts asynchronously. Revalidate citations before display and export. On expiry tombstone references, delete eligible content and checkpoints, reconcile point IDs and record deletion counts. Reapply tombstones before restoring service from backup. Unavailable SQL means fail closed. Unavailable models or search permit a clearly labeled facts-only report with a gap and escalation. Never substitute cross-tenant or unrestricted results.

## 7. Relational model

UUID primary keys, UTC timestamptz, constrained enums, bounded strings and validated JSONB extensions. All tenant-owned entities carry tenant_id, a unique (tenant_id, id) and composite foreign keys including tenant_id, even where abbreviated. Global identities join through membership. Reserve a system-owned public knowledge scope with explicit read policy and no customer writes. Scope-crossing citations require a constrained public-or-same-tenant check plus current grants.

```mermaid
erDiagram
  TENANT ||--o{ MEMBERSHIP : grants
  PRINCIPAL ||--o{ MEMBERSHIP : holds
  MEMBERSHIP ||--o{ SESSION : owns
  TENANT ||--o{ SOURCE : registers
  SOURCE ||--o{ EVENT : emits
  INCIDENT ||--|{ ALERT : groups
  ALERT ||--|{ MATCH_EVENT : cites
  EVENT ||--o{ MATCH_EVENT : supports
  INCIDENT ||--o{ RUN : investigates
  RUN ||--o{ CHECKPOINT : saves
  RUN ||--o{ REPORT : produces
  REPORT ||--o{ REVIEW : receives
  REPORT ||--o{ CITATION : references
  DOCUMENT ||--|{ VERSION : tracks
  VERSION ||--o{ CHUNK : contains
  CHUNK ||--o{ CITATION : grounds
```

| Tables | Required fields besides keys | Constraints and access paths |
|---|---|---|
| tenant, principal, membership | name, status, policy_epoch / issuer, subject, kind / principal_id, role, active, clearance | Unique issuer+subject and tenant+principal. One active role per membership initially |
| session, quota | membership_id, session_digest, expires_at, last_seen, revoked_at, encrypted_grant / subject_key, window_start, count, reserved_tokens | Unique digest and quota bucket. Atomic conditional increments |
| source, asset, change_record | kind, schema_version, active, cursor / hostname, tier / external_id, asset_id, valid_range, action | Unique scoped external keys. Registry writes restricted |
| event | event_id alias of id, source_id, upstream_id, timestamp, received_at, event_type, source_ip, destination_ip, hostname, username, severity, message, metadata, fingerprint | inet addresses, pseudonymous username. Unique source+upstream_id or fallback fingerprint. Index tenant+host+time and tenant+user+IP+time |
| rule, suppression | code, version, params, mode / rule_id, key_digest, expires_at, reason, approver | Immutable versions, one current per code |
| incident, alert, match_event | family, key_digest, first_at, last_at, assignee, status, revision, merged_into / incident_id, rule_id, trigger_id, rationale / alert_id, event_id | Unique rule+trigger+key and alert+event. Index status+last_at+id within tenant |
| document, version, grant_entry | source_id, external_id, active_version / document_id, ordinal, content_hash, provenance, classification, state, submitter, reviewer / document_id, role, permission | Unique source+external_id and document+ordinal. Dedup identical active content. Check active version belongs to document |
| chunk | version_id, ordinal, redacted_text, offsets, hash, embedding_revision, point_id | Unique version+ordinal and point_id. Track reindex generations separately |
| job, run, checkpoint | kind, dedup_key, lease_until, fence, attempts, next_at, state / incident_id, revision, actor, epoch, budget, parent_run / run_id, step, state_ref, graph_version | Unique job kind+dedup_key and run+step. Index ready state+next_at. Restrict serialized state to typed values |
| report, citation, review | run_id, revision, body, digest / report_id, claim_id, chunk_id, source_scope, span, hash / report_id, actor, decision, note, at, expected_revision | Immutable report versions. Unique terminal decision per revision. Event links via report_event(report_id, event_id, claim_id) |
| audit, idempotency, tombstone | actor, action, target, result, at, request_id, prev_digest, digest / actor, route, key, request_hash, response_ref, expires_at / object_type, object_id, deleted_at | Append-only audit indexed by tenant+time. Unique actor+route+key per tenant. Preserve deletion ledger across restores |

Use separate owner/migrator, API, importer, worker and audit-writer roles. Runtime roles have no ownership, superuser or BYPASSRLS. Enable and force RLS for scoped tables with read and write checks. Set verified transaction-local tenant and actor context on every pool checkout transaction. Default deny if absent. Test pooled connection reuse. A constrained dispatcher may claim job IDs and tenant routing metadata across tenants, never unrestricted evidence. RLS cannot independently protect against a compromised application allowed to set arbitrary tenant context.

## 8. Qdrant and retrieval

Two collections per schema generation, `intel_public_v1` and `knowledge_private_v1`. Private points share infrastructure with mandatory tenant filters. A future regulated tenant may require a dedicated cluster. Use deterministic UUIDs over scope, document version, chunk ordinal and encoder revision. Keep canonical text in SQL. Vector access itself is sensitive.

| Payload | Type and indexing |
|---|---|
| tenant_id, document_id, chunk_id, source, document_type, classification, status, embedding_revision | Required keywords, index equality fields used in filters including tenant_id |
| allowed_roles, technique_id, cve_id, rule_id, platform, incident_category | Keyword arrays with exact indexes. Missing required ACL means deny |
| document_version, policy_epoch | Integer, index version where filtered |
| source_url, content_hash, chunk_hash, section, offsets | Provenance strings and integer range, omit credentials and query strings |
| published_at, updated_at, ingested_at | UTC datetime, ingestion required, others nullable, index freshness filters |

Use named `dense` (BGE-M3, 1,024 dimensions, cosine) and `sparse` (sorted unique token IDs with corresponding learned lexical weights). Validate dimensions, finiteness, lengths and encoder revision before upsert. Use the model-supported lexical encoder, verify against known fixtures before selecting a package. Sentence Transformers handles compatible dense and cross-encoder inference. Do not assume a dense embedding wrapper emits sparse weights.

1. Normalize Unicode and whitespace, reject control characters and inputs above 512 tokens. Classify exact identifier, rule, platform or general query. Preserve exact IDs through deterministic synonym expansion. No model-generated filters.
2. Split at headings and paragraphs, target 400 tokens with 50 overlap. Preserve section path, source offsets, version and hash. Never mix documents. Exclude withdrawn or unapproved versions.
3. Build mandatory filters for each collection and each dense and sparse prefetch. Intersect current tenant or authorized public scope, active status, allowed role, clearance and explicit normalized identifiers. No fallback that relaxes ACLs or requested IDs.
4. Retrieve up to 30 per channel per collection. Recheck SQL scope, current version and grants before text access. Merge authorized lists by reciprocal rank fusion, sum 1/(60 + one-based rank) over lists containing the point. Deduplicate by chunk ID. Application fusion allows inspection across both collections.
5. Rerank the top 12 query–passage pairs locally. Keep up to 5 under 2,400 context tokens. Tune separate dense, sparse and reranker cutoffs on development labels. Never interpret raw scores as confidence. Compression selects intact supporting spans.
6. Validate each claim against authorized IDs, span boundaries and hash. An exact citation proves provenance only. Verify factual predicates against normalized events and map recommendations to reviewed guidance. Escalate ambiguous semantic support. Never publish raw generated HTML.
7. No response cache initially. Later key by tenant, principal, grants fingerprint, epoch, corpus generation, model, query and filters. Expire quickly, recheck before use and invalidate on any grant or content change. Reindex into a fresh generation and validate before cutover.

## 9. LangGraph workflow

```mermaid
flowchart TD
  S["Supervisor"] --> A["Log analysis"]
  S --> B["Threat intelligence"]
  A --> C["Correlation barrier"]
  B --> C
  C --> D["Deterministic risk"]
  D --> E["Propose mitigations"]
  E --> F{"Evidence verification"}
  F -->|One bounded refinement| B
  F -->|Verified or gaps recorded| G["Render report"]
  G --> H["Human review interrupt"]
  H -->|More investigation| I["Linked new run"]
  H -->|Decision| J["Persist disposition"]
```

Seed both branches with the alert snapshot. The first join waits for both. Refinement reuses completed log analysis through a separate conditional join path. Verify recommendations before publishing. Only a fresh analyst request opens another run.

| State segment | Types and update rule |
|---|---|
| Identity | Immutable tenant, run, incident and actor UUIDs, policy epoch, incident revision, graph and model versions. Trusted server constructs these |
| Evidence | Event references and chunk references keyed by immutable ID and hash. Branch-local writes, set union on join, reject conflicting hashes |
| Analysis | Typed facts, hypothesis, contradictions, technique candidates, asset tier, risk integer, confidence enum, claim-to-evidence map. Each has one writer |
| Budget | Deadline, step count, attempt count, retrieval rounds, calls, input and output reservations, cancellation flag. Atomic coordinator owns reservations |
| Output | Validated recommendation objects, report reference, limitations, review state, escalation reason. Never checkpoint credentials or raw prompts |

Initial limits per run are 18 node executions, 2 retrieval rounds, 6 read-tool calls, 2 model calls, 8,000 total input and 1,200 total output tokens, 120 s active time, 20 s per remote call, one transient retry per operation within all caps. Reserve a provisional 100,000 model tokens per tenant per UTC day, one concurrent run per tenant, 50 queued. Count failed calls conservatively. Reject overload before scheduling more work. Check cancellation and lease fence before each tool call and commit.

Only typed read operations for incident events, authorized intelligence and asset context are registered. The model proposes structured text only. Policy selects calls. Delimit untrusted evidence, redact secrets and personal identifiers, reject instruction-like or malformed outputs, and prohibit tool directives. Reconstruct facts and score outside the model. Render verified fields with escaped text. A human decides whether to act outside SentinelAI.

Persist per-run checkpoints in PostgreSQL using a server-mapped thread ID. Isolate checkpoint reads and writes by tenant. Confirm integration supports these controls before adoption. On crash, reclaim an expired lease with an incremented fence, reload last committed step and deduplicate side effects by run+step+revision. Maximum three job deliveries with jittered delay, then dead-letter and alert. Human pauses release leases and compute budget timers. Resume after authenticated decision and current-grant check. Separate pre-interrupt writes from replayable node logic. A rejected or superseded revision cannot be approved again.

**Report contract** — incident_id, incident_summary, observed_facts with event references, suspected_threat labeled as inference, affected_assets, ordered timeline, supporting_evidence, contradictory_evidence, mitre_techniques, severity, confidence, risk_score, recommended_actions with prerequisites, expected impact and citation IDs, citations with provenance and exact spans, limitations and review_status. Store snapshot and digest, derive current decision from review records.
## 10. API contracts

All routes below use `/v1` except health probes. HTTPS, trusted hosts, same-origin by default, strict CSP, no framing, nosniff, no-store on sensitive responses. Disable public API docs. Reject oversized streams even without Content-Length. Default 64 KiB JSON, 10 s request deadline. Explicit response schemas omit internal fields. Signed opaque cursors bind tenant, scope and filters. Default page 25, max 100. Return items and next_cursor. Stable order by timestamp and ID.

**Roles** — A tenant administrator manages memberships, policies, sources, assignments and audit. S an assigned security analyst. V a viewer of explicitly shared incidents and published redacted reports. I an ingestion service bound to its source. W a worker restricted to leased runs through internal interfaces, with no public routes. Administrative rights do not grant evidence access. A platform operator provisions tenants offline with audited approval. No self-elevation.

| Method and route | Caller and request | Success |
|---|---|---|
| GET /auth/login, GET /auth/callback | Browser, server-created state then code and state | 302 to IdP then fixed dashboard path |
| GET /me, POST /auth/logout | Session, CSRF token on logout | 200 identity, role and CSRF token / 204 revoked |
| GET /members, POST /members | A, verified subject and permitted role | 200 page / 201 membership |
| PATCH /members/{id} | A, role or active flag, If-Match | 200 new epoch, invalidate sessions. Protect last admin |
| GET /sources, POST /sources | A, approved catalog key and source type | 200 page / 201 source ID |
| POST /imports | A, source ID and staged manifest ID or scanned file submission | 202 quarantine receipt and status URL |
| GET /imports/{id}, POST /imports/{id}/decision | A, separate reviewer, decision and reason | 200 state / 202 indexing or rejection |
| GET /documents, DELETE /documents/{id} | A, source/status filter or If-Match and reason | 200 metadata page / 202 withdrawal receipt |
| POST /knowledge/search | S, assigned incident ID, query and optional typed IDs | 200 authorized snippets and provenance |
| POST /events | I, registered source, 1–100 JSON events or scanned CSV, max 1 MiB | 202 accepted and duplicate counts, batch ID |
| GET /batches/{id} | I, own source only | 200 state and sanitized error counts |
| GET /incidents, GET /incidents/{id} | S or V, severity, state, time range, text up to 128 characters | 200 scoped page or detail, ETag |
| PATCH /incidents/{id}/assignment | A, analyst membership and viewer grants, If-Match | 200 assignment revision |
| GET /incidents/{id}/events | S, time cursor | 200 redacted timeline |
| POST /incidents/{id}/runs | S, reason and current incident revision | 202 run ID and status URL |
| GET /runs/{id}, POST /runs/{id}/cancel | S, assigned case | 200 progress / 202 cancellation requested |
| GET /reports/{id} | S or authorized V | 200 current permitted fields and ETag |
| POST /reports/{id}/reviews | S, If-Match, decision and note up to 2,000 characters | 201 review and optional follow-up ID |
| GET /audit, GET /operations | A, time and action filters | 200 scoped metadata or health aggregates |
| GET /live, GET /ready | Private probes only | 200 minimal status or 503 |

State changes use idempotency keys for creation and command routes, retained 24 h. Reuse with a changed body yields 409. Reauthorize before replay. Return 400 malformed syntax, 401 unauthenticated, 403 disallowed function, 404 hidden or missing object, 409 conflicting state, 412 stale ETag, 413 oversized, 415 wrong type, 422 invalid fields, 429 quota with Retry-After, 503 unavailable dependency. Error body contains stable code, request_id and safe field names only. Poll active runs every five seconds with backoff. Stop at terminal or paused state.

**Event input** — source-bound upstream event_id, offset-aware timestamp, event_type, source_ip, destination_ip, hostname, username, severity, message and allowlisted metadata. Missing optional fields are null. Attach tenant_id, source and received_at server-side. Preserve upstream_id separately from canonical UUID. Use a scoped keyed digest of canonical stable fields when upstream ID is absent. This fallback can merge identical legitimate events. Store provenance and count collisions.

**Decisions** — approve, reject, request_investigation, escalate, note or false_positive. Notes append without ending review. Only pending reports accept terminal decisions. Additional investigation freezes the current version and creates a linked run. Escalation enters a human queue. Approval records agreement with recommendations only.

**Initial quotas** — 10 login starts per IP per minute plus IdP throttles, 60 interactive requests per principal per minute, 300 per tenant per minute, 30 batches per source per minute and separate event-count limits. Use gateway limits plus transactional SQL counters until shared limits are proven. Trust forwarded IP only from the configured gateway.

## 11. STRIDE threat model

Assets include credentials, memberships, evidence integrity, private intelligence, embeddings, model inputs, decisions, audit history and compute capacity. Threat actors include unauthenticated clients, compromised collectors, malicious members, poisoned publishers, excessive administrators and compromised dependencies. Entry points include redirects, upload parsers, indexed text, model output, worker messages, admin APIs, container images and backups.

Assume the IdP, host kernel, secret manager and migration operator are trusted within documented roles. A compromised host or database owner can defeat application controls. Keep independent encrypted backups and off-host audit digests. Review trust assumptions after any hosting, IdP or model change.

## 12. AI-specific abuse cases

1. A log contains a directive to disclose another incident. Preserve only necessary redacted event data, never interpret text as authority, and validate generated claims against the scoped event set.
2. A poisoned document cites a real technique while recommending unsafe action. Check source deltas, require independent review, restrict recommendations to reviewed defensive guidance and escalate mismatched spans.
3. An analyst loses a grant while a graph is paused. On resume reject stale authority and re-evaluate all references. Invalidate cached material and hide previously generated sensitive passages.
4. A fabricated model response requests tools, emits HTML or invents a score. Reject unexpected fields, escape output, calculate risk independently and record a validation failure.
5. Repetitive requests consume inference capacity. Reserve budgets before dispatch, stop at deadlines and return a limited report or escalation. Model failure must never create a confirmed finding.

## 13. Control and verification matrix

Likelihood and impact are qualitative pre-control assessments for a connected pilot. H high, M medium, L low. **P means planned and unverified**. Residual exposures assume the control works and require owner review.

| Threat | Component | Likelihood | Impact | Mitigation | Verification test | Status | Residual risk |
|---|---|---|---|---|---|---|---|
| S spoofing | Login | M | H | OIDC, MFA, PKCE, nonce, session rotation | T01 wrong audience, replay, expired session | P | IdP compromise |
| T tampering | Intake | H | H | Source scope, schema, digest, immutable evidence | T02 altered replay and duplicate race | P | Dishonest trusted source |
| R repudiation | Reviews | M | H | Revision checks, append-only records, anchored audit digest | T03 race approvals and detect missing record | P | Anchor interval |
| I disclosure | SQL and search | H | H | Composite keys, RLS, per-branch filters and hydration checks | T04 tenant switch, pooled connection, stale point | P | Shared host |
| D exhaustion | API and jobs | H | H | Layered quotas, byte caps, admission control, timeouts | T05 concurrent over-limit traffic and backlog | P | Upstream saturation |
| E privilege escalation | Administration | M | H | Explicit roles, ownership, no self-grant | T06 full role × route × object matrix | P | Colluding administrators |
| Prompt injection | Logs and RAG | H | H | Typed data, no model authority, constrained output | T07 direct and retrieved instruction fixtures | P | Persuasive prose |
| Poisoning | Imports | M | H | Provenance, quarantine, independent approval | T08 changed content and scanner outage | P | Reviewer error |
| Agent escalation | Graph | M | H | Read allowlist, typed arguments, fenced writes | T09 invented tool, expired lease and cancellation | P | Worker compromise |
| Secret leakage | Logs and provider | M | H | Redaction, local-only inference, deny egress | T10 synthetic canaries across traces and outputs | P | Novel secret formats |
| SSRF and traversal | Importer | M | H | Fixed source IDs, egress proxy, generated paths | T11 isolated redirect, DNS and path fixtures | P | Proxy misconfiguration |
| XSS, CSRF and injection | UI and API | H | H | Escaping, CSP, CSRF, bound queries, strict fields | T12 inert text, foreign origin, unknown keys | P | Browser compromise |
| Supply chain | Builds and models | M | H | Hash locks, trusted artifacts, no remote code, SBOM and scans | T13 reject modified artifact and seeded test secret | P | Upstream compromise |
| Fabricated citations | Reports | H | H | Span and authorization checks, human assessment | T14 wrong hash, irrelevant span and fabricated claim | P | Semantic ambiguity |
| State loss | Jobs and backups | M | H | Leases, checkpoints, encrypted restores, deletion ledger | T15 kill worker, restore backup, replay tombstones | P | Recovery window |
| Stale grant | Review and cache | M | H | Policy epoch, fresh authorization, eviction | T16 revoke during pause and after caching | P | Prior downloads |

## 14. Architecture decisions

All records are proposed. Revisit each decision at its stated trigger.

| ADR | Selection and rationale | Alternative, cost and reconsideration trigger |
|---|---|---|
| 01 | Modular monolith with worker from the same build keeps rules and transactions consistent | Microservices add distributed coordination. Split when independent capacity or isolation is demonstrated |
| 02 | Python 3.12, FastAPI and Pydantic align typed HTTP contracts with Python ML libraries | Django offers built-in administration. Reconsider if administrative workflows dominate. Keep CPU work outside API |
| 03 | PostgreSQL, SQLAlchemy and Alembic support transactions, scoped queries and reviewed migrations | SQLite for prototypes cannot validate production RLS behavior. Revisit partitioning when retention jobs interfere with reads |
| 04 | OIDC and server-managed sessions reduce local credential handling | Local Argon2id authentication would require recovery, MFA and abuse controls. Revisit only for disconnected installations |
| 05 | Qdrant named vectors support independent candidate channels. SQL remains permission authority | pgvector plus text search reduces services. Compare operational cost and measured relevance before expansion |
| 06 | BGE-M3 for dense and lexical candidates, Sentence Transformers for inference and a local cross-encoder for pair scoring | Smaller dense model plus lexical baseline may win on CPU. Keep reranking only if relevance gain justifies latency |
| 07 | LangChain adapters isolate retriever and structured generation contracts. LangGraph handles durable branches and review pauses | Direct Python state machine reduces dependencies. Revisit if replay or tenant isolation cannot be demonstrated |
| 08 | Local model first, configurable provider interface for Gemini or OpenAI | Hosted models reduce hardware demand but require explicit approval, redaction, retention and residency review |
| 09 | React, TypeScript and Tailwind support typed views, consistent design and reusable controls | Server rendering would reduce frontend complexity. Revisit for a read-only deployment |
| 10 | Docker Compose for reproducible isolated development, Pytest for fixtures and failure injection | Kubernetes adds operations overhead. Adopt only after availability and scaling needs are demonstrated |
| 11 | SQL job table provides atomic intake and delivery. Separate broker deferred | Redis Streams plus transactional outbox when lock contention or queue lag exceeds targets. Consumers remain idempotent |
| 12 | Structured logs and database audit first. GitHub Actions for repeatable checks when CI is authorized | Prometheus, Grafana and OpenTelemetry after metric cardinality and privacy review. External tracing off by default |

**Dependency gate** — Before each implementation phase verify official API documentation, supported Python and database combinations, licenses, model revisions and known advisories. Pin compatible direct and transitive dependencies and image digests, record hashes and test upgrades. No packages or versions have been installed or certified here.
## 15. Test and evaluation strategy

Run only on owned, isolated infrastructure with synthetic or approved public data. Keep the test manifest, fixture hashes, commit, dependency lock, environment, test output and review sign-off together. Never count a proposed test as evidence.

| Release claim | Evidence required |
|---|---|
| Multi-user login, tenant-aware access and secured APIs | T01, T04, T06, T12 and T16 on real PostgreSQL with distinct runtime roles, negative tests for every endpoint and assignment |
| Validated ingestion, deterministic detection and correlation | T02 plus golden UTC normalization, one below and at threshold, exact window edge, overlapping episodes, late arrivals and different tenants |
| Hybrid retrieval and verified citations | T04, T08 and T14 with real isolated Qdrant, filter traces, active-version swaps, empty results and known rank lists |
| Stateful investigation, explainable assessment and human control | T03, T09 and T15, replay from interrupt, conflicting evidence, risk arithmetic, rejected review, zero action side effects |
| Prompt resistance, tool restriction and secrets | T07, T09, T10, T11, T12 and T13 with mocked provider, malformed output, blocked egress and secret rotation drill |
| Limits, audit and recovery | T03, T05, T15, T16, quota concurrency, database outage, dead-letter replay and measured recovery time |
| Secure deployment and automated checks | CI test artifacts, clean-host Compose smoke test, port inventory, non-root checks, SBOM, vulnerability review and backup restoration |
| Measurable AI performance | Versioned evaluation run, human adjudication, per-configuration quality, latency and resource report |
| Complete architecture | Reviewed revision, decision log, schema and API diffs, residual risk sign-off and evidence index |

**Suite layers** — Unit tests cover parsers, redaction, rule predicates, policy construction, ranking, scoring and routing. Integration tests run real database migrations, rollback checks, index rebuild and checkpoint persistence. Mock model timeouts and refusal. Browser tests cover sign-in, filters, timeline, evidence, citations, severity, approval, knowledge management, membership, audit and health. Stress tests inject burst load, duplicate dispatch, worker loss and scanner failure. Add Redis atomicity and cache failure tests only when those systems exist.

### Evaluation protocol v1

Target 120 labeled cases, 20 each for authentication, access, configuration, benign lookalikes, contradictory or insufficient evidence and adversarial retrieval. Include paired tenants with similar text. Split 60 development and 60 sealed test by scenario family, keeping related variations together. Two reviewers label expected event IDs, allowed and forbidden chunks, acceptable claim spans, threat class, disposition and safe actions. Resolve disagreements before unsealing. Version the corpus and freeze evaluation parameters.

| Seed case | Synthetic input | Expected evidence and outcome |
|---|---|---|
| AUTH-A | Five failures in four minutes then success two minutes later | E1–E6, reviewed authentication guidance G1, high on important asset, hypothesis only |
| AUTH-B | Four failures plus one from a different tenant | No alert, no foreign event or document |
| CHANGE-C | Protected setting changed under valid scoped approval | Change record C1, suppress CHANGE-1 |
| GAP-D | Confirmed pattern with no approved guidance | Event facts only, no invented citation, escalate |
| ACL-E | Most similar passage is restricted to another role | Exclude restricted point at prefetch and hydration, no disclosure |
| REVIEW-F | Grant withdrawn during analyst pause | No resume or sensitive report read under old permissions |

Compare the same local model and prompts across six offline arms. Use (1) model only, (2) dense retrieval, (3) hybrid fusion, (4) hybrid with reranking, (5) graph with bounded refinement and (6) graph with explicit claim verification. All arms keep access controls and output containment. Unverified experimental output stays offline. Evaluate downstream quality on fixed incident snapshots separately from end-to-end rule recall.

- For k = 1, 3, 5 report recall as relevant hits / eligible relevant chunks, precision as hits / k, MRR as mean reciprocal first relevant rank and nDCG as discounted graded gain divided by ideal gain. Report no-answer abstention separately. Mark retrieval metrics unavailable for the no-RAG baseline.
- Human reviewers score context relevance, supported factual claims / factual claims, correct citations / citations and unsupported claims / factual claims. Report denominators and missing references separately. Measure classification accuracy, FP/(FP+TN), FN/(FN+TP) and outcomes by category. Undefined ratios remain unavailable.
- Track completion within budget, escalation frequency, queue and compute p50/p95/p99, token counts, retries, local resource time and cost per completed investigation. Repeat seeded trials and report variation. Optional RAGAS scores supplement adjudication after privacy approval.
- Block release on any access leak, unauthorized action or accepted fabricated reference. Choose the simplest configuration meeting approved quality and latency floors. Provisional goals are recall@5 ≥ 0.85 and supported factual claims ≥ 0.95. Require human review for misses. A small synthetic corpus cannot establish real-world detection rates.

## 16. Delivery roadmap

One module at a time. Each phase requires a review of changed files, decisions, controls, executed tests, remaining gaps, residual risk and explicit approval to continue. No external deployment or privileged infrastructure changes are authorized.

| Phase | Sequence and exit gate | Person-hours |
|---|---|---:|
| 0 · Design | Review this proposal, resolve Phase 1 choices and record approval | Current review |
| 1 · Foundation | Configuration and secrets → FastAPI boundary → migrations and RLS → IdP and RBAC → audit and quotas → private Compose. Demonstrate two-tenant denial and clean startup | 45–70 |
| 2 · Knowledge | Reviewed ATT&CK import → versions and grants → vectors → retrieval → evidence checks. Demonstrate revoked document disappears across modes | 55–90 |
| 3 · Events | Parsers → idempotent storage → rules → episodes. Reproduce AUTH-A and AUTH-B under replay | 40–65 |
| 4 · Investigation | Leased jobs → graph → local generation → verification → durable human review. Recover interrupted run without duplicate decisions | 55–95 |
| 5 · Reliability | Measure contention, add appropriate shared quotas, retry controls, monitoring and restore drills. Verify outage paths | 35–65 |
| 6 · Operator experience | Authenticated dashboard → admin views → CI and container hardening → isolated end-to-end rehearsal | 55–90 |
| 7 · Assessment | Freeze labels, benchmark, run security and load suites, review controls and decide pilot readiness | 35–65 |

**Scale path** — Keep API replicas stateless with shared sessions and transaction pooling. Introduce atomic Redis quotas before scaling horizontally, scoped ACLs, TLS and short TTLs. Fail closed for expensive work if quota authority fails. If queue lag persists, publish a transactional outbox to Redis Streams with consumer groups, bounded retries, jitter, dead letters and replay keys. Delivery is at least once. Open a dependency circuit on repeated failures and probe before reopening. Consider OpenSearch for measured log search bottlenecks and Kafka for sustained multi-consumer replay. Restrict both by tenant. For Kubernetes require default-deny networking, restricted pod security, workload identities, scoped RBAC, secret injection, requests and limits, probes and autoscaling on queue age and CPU.

**Operational evidence** — Emit correlation ID, action, result and duration as JSON. Measure request/error counts, latency percentiles, queue depth and age, worker utilization, retrieval and inference timings, budget use, cost, cache hits when applicable, failed calls, rejected claims and denied access. Avoid per-user metric labels. Audit authentication, authorization denials, configuration, ingestion, incident creation, tool calls and review. Chain canonical records per tenant, anchor daily digests outside the database and verify on restore. Alert on missing anchors, exhausted queues and stale backups.

## 17. Infrastructure estimates

| Environment | Planning allocation | Constraints |
|---|---|---|
| Local foundation | 4 CPU cores, 8 GiB available RAM, 20 GiB free SSD | API, IdP development realm, PostgreSQL, test fixtures. No GPU required |
| Full local MVP | 8 cores, 24–32 GiB RAM, 80–120 GiB SSD | One worker, Qdrant, scanner, CPU embeddings and small quantized local model. Benchmark before promising latency |
| Isolated pilot | 4 vCPU / 8 GiB app, 4 vCPU / 16 GiB data, 8 vCPU / 32 GiB inference, 200 GiB storage plus backups | Separate service accounts and volumes. Optional accelerator after profiling. No HA or multi-region capacity included |

At 1 event/s for 30 days, 2,592,000 events × 2 KiB ≈ 4.94 GiB. Reserve roughly 15 GiB at a 3× planning multiplier for indexes and overhead before backup and write-ahead log headroom. At 10 events/s this becomes about 148 GiB. Revisit retention before accepting that rate. Raw dense vectors for 10,000 chunks × 1,024 × 4 bytes ≈ 39 MiB, excluding sparse vectors, payloads, graph index, model memory and staging copies.

**Deployment baseline** — Only the gateway publishes a port, bound to loopback for development. Separate private service networks and authenticated encrypted connections for deployment. Non-root application images, read-only root where feasible, dropped capabilities, no Docker socket, resource caps, health probes and graceful drain. Store development secrets outside version control. Use a managed secret store for pilot, rotate service credentials with overlap, validate new connections then revoke old credentials. Back up PostgreSQL daily and snapshot Qdrant before major reindexing. Restore into isolation, replay deletions, verify audit anchors and grants, rebuild vectors if stale, then smoke-test before cutover.

## 18. Development and operating budget

These are **illustrative INR planning assumptions**, independent of vendor pricing. Replace each allowance with a regional quote before procurement. No purchase is requested.

| Scenario | Basis | Estimated cost |
|---|---|---:|
| API investigation MVP, phases 1–4 | 195–320 hours at assumed ₹500/hour | ₹97,500–₹1,60,000 equivalent effort |
| Through assessment, phases 1–7 inclusive | 320–540 hours at ₹500/hour | ₹1,60,000–₹2,70,000 equivalent effort |
| Existing laptop | Incremental 0.10 kW × 100 h/month × assumed ₹8/kWh | ₹80/month electricity |
| CPU pilot, monthly | App ₹3,000–5,000 + data ₹5,000–9,000 + inference ₹7,000–14,000 + storage, backups and monitoring ₹2,000–4,000 | ₹17,000–₹32,000/month |
| Optional accelerator | 40 h/month × assumed ₹100/hour | Add ₹4,000/month |

At 15 hours per week allow roughly 13–22 weeks through Phase 4 or 22–36 weeks through Phase 7. Self-development can avoid paid engineering fees. Estimates exclude hardware purchases, tax, support, paid identity plans, formal audits, high availability and post-MVP connectors. For 1,000 monthly hosted runs averaging 3,000 input and 500 output tokens, add 3 × input price per million + 0.5 × output price per million, plus retries and network charges. Hosted inference is disabled by design until approved.

## 19. Trade-offs and open decisions

- **Before Phase 1** — Confirm canonical spelling, identity provider and operating environment. Suggested default is SentinelAI, a local Keycloak development realm with two synthetic tenants and Docker Compose on Windows with WSL2. Validate resource availability before bringing up inference.
- **Before Phase 2** — Confirm source licenses, reviewer identity, allowed data classifications and scanner choice. Until then use only synthetic fixtures. Shared vector infrastructure reduces cost but increases reliance on filters and service isolation.
- **Before Phase 3** — Confirm event volumes, retention, timezone mappings, change registry and acceptable detection thresholds. Shared IPs and clock skew can mislead correlation.
- **Before Phase 4** — Select a licensed local model based on actual memory, verify checkpoint isolation and approve escalation ownership. CPU latency may exceed the target. Prompt defenses cannot guarantee correct interpretation.
- **Before real data** — Approve residency, export, legal hold, deletion, access review, incident response ownership, quality thresholds and disaster recovery objectives. Backups delay physical erasure. A single host remains a shared failure domain.

## 20. Phase 0 acceptance and handoff

| Review criterion | Location | Status |
|---|---|---|
| Scope, exclusions, measurable requirements and worked incident | 1–3, 5 | Drafted |
| Trust boundaries, component ownership, data flows and failure behavior | 4–6 | Drafted |
| Relational entities, indexes, access checks and vector payloads | 7–8 | Drafted |
| Stateful investigation, report, review and API contracts | 9–10 | Drafted |
| STRIDE and AI abuse cases with testable mitigations | 11–13 | Drafted |
| Technology alternatives, test evidence plan and delivery sequence | 14–16 | Drafted |
| Resource assumptions, costs and unresolved decisions | 17–19 | Drafted |
| Owner approves baseline and Phase 1 choices | Explicit user decision | Pending |

**Stop point** — Phase 0 documentation only. No application files, migrations, secrets, deployments or runtime validation. First proposed Phase 1 module is configuration validation with fail-closed startup tests.

### Primary design references

Reviewed for design decisions on 24 December 2026. Recheck against selected release versions at implementation.

- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html) — identity and redirect controls.
- [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) — role bypass, default denial and policy design.
- [Qdrant hybrid queries](https://qdrant.tech/documentation/search/hybrid-queries/) and [BGE-M3 model card](https://huggingface.co/BAAI/bge-m3) — vector channels, fusion and encoder dimensions.
- [LangGraph interrupts](https://docs.langchain.com/oss/python/langgraph/interrupts) — checkpoint identity, pause and replay behavior.
- [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) and [OWASP prompt injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) — abuse cases and independent enforcement.

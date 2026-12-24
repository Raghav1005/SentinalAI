# SentinelAI — Agentic Cybersecurity Threat Investigation Platform

## 1. Role and objective

Act as a Senior AI Engineer, Cybersecurity Architect, Backend Engineer, DevSecOps Engineer and Distributed Systems Architect.

Design and implement a production-oriented, secure, scalable and modular cybersecurity threat investigation platform named **SentinelAI**.

The platform must use Retrieval-Augmented Generation (RAG), LangChain, LangGraph, Qdrant and deterministic security detection mechanisms to investigate security incidents, retrieve threat intelligence, correlate evidence, assess risks and generate evidence-backed mitigation recommendations.

This must not be a simple cybersecurity chatbot. Build an enterprise-oriented Security Operations Center (SOC) copilot.

The platform must operate as a defensive cybersecurity system. It must not autonomously exploit vulnerabilities, attack external systems or execute destructive remediation actions.

## 2. Engineering principles

Follow these principles throughout development:

- Security by design.
- Privacy by design.
- Zero-trust architecture.
- Defense in depth.
- Principle of least privilege.
- Separation of concerns.
- SOLID principles.
- Clean architecture.
- Fail-secure defaults.
- Explicit trust boundaries.
- Evidence-backed AI reasoning.
- Human-in-the-loop decision-making.
- Observability by default.
- Test-driven development where practical.
- Infrastructure simplicity before premature optimization.

Start with a modular monolith. Design module boundaries so that individual components can later become independent microservices.

Do not introduce unnecessary architectural complexity.

## 3. Technology stack

### Core technologies

- Python 3.12 or another mutually compatible supported version.
- FastAPI.
- Pydantic.
- LangChain.
- LangGraph.
- Qdrant.
- PostgreSQL.
- SQLAlchemy.
- Alembic.
- Hugging Face Sentence Transformers.
- BGE-M3 or a compatible dense and sparse embedding model.
- Cross-encoder reranking.
- Configurable LLM provider supporting Gemini, OpenAI or local models.
- React with TypeScript.
- Tailwind CSS.
- Docker and Docker Compose.
- Pytest.

### Production extensions

Introduce these only after the core MVP is stable:

- Redis for caching, distributed rate limiting and temporary state.
- Redis Streams for asynchronous investigation jobs.
- OpenSearch for large-scale operational log storage and search.
- Kafka for high-throughput event streaming when justified.
- Prometheus and Grafana for monitoring.
- OpenTelemetry for distributed tracing.
- LangSmith or a privacy-compatible alternative for LLM observability.
- Kubernetes for horizontal scaling when justified.
- GitHub Actions for CI/CD.

Use compatible, pinned dependency versions. Verify current official documentation before selecting APIs. Do not invent package methods or use deprecated APIs without justification.

## 4. High-level architecture

Implement the following logical architecture:

```text
                   KNOWLEDGE PIPELINE
                           |
     MITRE ATT&CK / NVD / CISA / OWASP
                           |
                 Knowledge Ingestion
                           |
          Parsing / Validation / Chunking
                           |
             Dense + Sparse Embeddings
                           |
                     Qdrant DB
                           |
                           |
                    RAG Engine
                           |
                           |
Security Logs --> Event Ingestion Pipeline
                           |
                Parsing / Normalization
                           |
                Operational Log Storage
                           |
             Detection / Correlation Engine
                           |
                   Investigation Queue
                           |
                 LangGraph Orchestrator
                           |
       +-------------------+-------------------+
       |                   |                   |
   Log Analysis     Threat Intelligence    Risk Analysis
       |                   |                   |
       +-------------------+-------------------+
                           |
                  Evidence Verification
                           |
                   Report Generation
                           |
                  Human Review / Approval
                           |
                       PostgreSQL
                           |
                     FastAPI API
                           |
                   React SOC Dashboard
```

Define explicit data flows, trust boundaries, service responsibilities, failure modes and security controls.

## 5. Knowledge ingestion pipeline

Implement ingestion connectors for:

- MITRE ATT&CK.
- NIST National Vulnerability Database.
- CISA Known Exploited Vulnerabilities Catalog.
- OWASP documentation.
- Sigma detection rules.
- Organization-specific security policies.
- Historical incident reports.

Use official APIs or approved public datasets wherever possible.

Implement:

- Source allowlisting.
- Source provenance tracking.
- Document validation.
- Content hashing.
- Deduplication.
- Document versioning.
- Incremental indexing.
- Scheduled knowledge updates.
- File type validation.
- File size limits.
- Safe document parsing.
- Malware scanning for uploaded files.
- Quarantine for suspicious documents.
- Knowledge poisoning detection and review.
- Document-level access control.

Do not automatically trust documents simply because they have been retrieved from an external source.

Preserve metadata including:

```text
document_id
chunk_id
source
source_url
document_version
content_hash
published_at
updated_at
ingested_at
tenant_id
classification
allowed_roles
technique_id
cve_id
platform
document_type
```

Separate public threat intelligence from private organization-specific knowledge.

## 6. Advanced RAG architecture

Implement a modular retrieval pipeline using LangChain and Qdrant.

The pipeline must support:

1. Query validation.
2. Query classification.
3. Query rewriting.
4. Metadata filter construction.
5. Dense semantic retrieval.
6. Sparse keyword retrieval.
7. Hybrid search.
8. Reciprocal Rank Fusion.
9. Cross-encoder reranking.
10. Context construction.
11. Context compression when necessary.
12. Evidence-backed answer generation.
13. Citation validation.
14. Structured output validation.

Support exact identifier filtering for:

- CVE IDs.
- MITRE technique IDs.
- Security rule identifiers.
- Platform names.
- Incident categories.

Use Qdrant named vectors for dense and sparse representations where appropriate.

Create payload indexes for frequently filtered fields.

Evaluate different retrieval configurations instead of assuming hybrid retrieval is always superior.

Implement configurable top-k retrieval, score thresholds, reranking limits and context token budgets.

### Secure retrieval requirements

- Derive tenant identity from authenticated backend context.
- Never trust tenant identifiers generated by the LLM.
- Enforce document-level and role-based authorization before returning retrieved content.
- Apply authorization constraints to every retrieval path.
- Do not allow the LLM to construct unrestricted database queries.
- Prevent cross-tenant retrieval.
- Include authorization context in cache keys.
- Invalidate affected cache entries when permissions change.
- Preserve citations and source provenance.
- Treat retrieved content as untrusted data.
- Do not execute instructions embedded in retrieved documents.

## 7. Security event ingestion

Support defensive analysis of:

- Linux authentication logs.
- Windows event logs.
- Firewall logs.
- Application logs.
- Cloud security events.
- SIEM alerts.
- Uploaded JSON and CSV security datasets.

Initially use public datasets and synthetic logs in an isolated development environment.

Implement a normalized event schema containing:

```text
event_id
tenant_id
timestamp
received_at
source
event_type
source_ip
destination_ip
hostname
username
severity
message
metadata
```

Validate every incoming event using Pydantic.

Implement:

- Timestamp normalization.
- Schema validation.
- Event deduplication.
- Input sanitization.
- Payload size limits.
- Rate limiting.
- Sensitive data redaction.
- Malformed event handling.
- Event provenance tracking.
- Secure event storage.
- Retention policies.

Never treat raw log messages as trusted instructions.

## 8. Deterministic detection and correlation engine

Do not use an LLM as the primary security detection mechanism.

Implement deterministic Python detection rules and configurable statistical methods.

Initially support defensive detection of:

- Repeated authentication failures.
- Suspicious login activity.
- Unusual account activity.
- Potential privilege changes.
- Suspicious access patterns.
- Repeated access violations.
- Abnormal event frequency.
- Unexpected changes in security-related configuration.

Correlate events using:

- Source IP.
- Destination IP.
- User identity.
- Hostname.
- Event type.
- Time windows.
- Incident identifiers.

Generate alerts only when documented detection criteria are satisfied.

Support configurable thresholds, rule versioning and false-positive handling.

Maintain evidence linking each alert to the original normalized events.

## 9. LangGraph investigation workflow

Implement a stateful investigation workflow using LangGraph.

Use deterministic functions for tasks that do not require LLM reasoning.

Create the following logical nodes:

### Supervisor node

- Initialize investigation state.
- Validate incident context.
- Route investigations.
- Enforce execution budgets.

### Log analysis node

- Retrieve relevant operational logs.
- Extract security indicators.
- Summarize observed events.
- Preserve original event references.

### Threat intelligence node

- Construct targeted retrieval queries.
- Retrieve relevant security documentation using RAG.
- Identify potentially relevant MITRE techniques.
- Retrieve known defensive mitigation guidance.

### Correlation node

- Connect operational evidence with threat intelligence.
- Identify supporting and contradictory evidence.
- Distinguish observed facts from inferred conclusions.

### Risk assessment node

- Calculate severity using documented scoring criteria.
- Consider asset criticality, evidence strength and potential impact.
- Avoid arbitrary LLM-generated numerical risk scores.
- Report uncertainty separately from severity.

### Evidence verification node

- Validate citations.
- Verify that conclusions are supported by evidence.
- Detect unsupported claims.
- Identify conflicting evidence.
- Request additional retrieval when necessary.

### Mitigation recommendation node

- Generate defensive recommendations.
- Cite relevant security guidance.
- Explain expected impact and prerequisites.
- Do not automatically execute remediation.

### Report generation node

Generate a structured incident report containing:

```text
incident_id
incident_summary
observed_facts
suspected_threat
affected_assets
timeline
supporting_evidence
contradictory_evidence
mitre_techniques
severity
confidence
risk_score
recommended_actions
citations
limitations
review_status
```

### Human review node

Allow authorized security analysts to:

- Approve recommendations.
- Reject recommendations.
- Request additional investigation.
- Escalate incidents.
- Add analyst notes.

Use LangGraph interrupts and durable checkpointing where appropriate.

### Workflow requirements

Implement:

- Typed shared state.
- Safe reducers for parallel updates.
- Conditional routing.
- Parallel execution where dependencies permit.
- Maximum graph execution steps.
- Maximum retry counts.
- Maximum tool calls.
- Token budgets.
- Execution timeouts.
- Cancellation support.
- Durable checkpoints.
- Recovery after worker failure.
- Human escalation when evidence remains insufficient.

Prevent infinite loops.

Do not silently convert uncertain findings into confirmed security incidents.

## 10. Authentication and authorization

Implement secure authentication using established libraries.

Prefer standards-based OpenID Connect integration for production. If implementing local authentication for the MVP, follow modern authentication security practices.

Support:

- Secure password hashing using Argon2id.
- Short-lived access tokens.
- Refresh token rotation and revocation.
- Secure session management.
- Login rate limiting.
- Account lockout or progressive throttling.
- Multi-factor authentication integration.
- Secure logout.
- Password reset token expiration.
- Session revocation.
- Token issuer and audience validation.

Never store plaintext passwords.

Define roles:

### Administrator

- Manage users and organizations.
- Configure security policies.
- Manage approved knowledge sources.

### Security Analyst

- Investigate assigned incidents.
- Review evidence.
- Approve or reject recommendations within granted permissions.

### Security Viewer

- Read authorized incidents and reports.
- No modification permissions.

### Ingestion Service

- Submit authorized security events.
- No access to unrelated user data.

### Investigation Worker

- Read authorized investigation context.
- Write investigation results.
- No administrative privileges.

Enforce authorization at the service and data-access layers.

Implement:

- RBAC.
- Resource-level authorization.
- Tenant isolation.
- Deny-by-default permissions.
- Object ownership validation.
- Protection against IDOR and broken object-level authorization.
- PostgreSQL row-level security where appropriate.

Do not rely on frontend access restrictions for security.

## 11. API security

Implement controls aligned with OWASP API Security guidance.

Protect against:

- Broken authentication.
- Broken object-level authorization.
- Broken function-level authorization.
- SQL injection.
- NoSQL injection.
- Cross-site scripting.
- Cross-site request forgery.
- Server-side request forgery.
- Path traversal.
- Unsafe file uploads.
- Mass assignment.
- Resource exhaustion.
- Sensitive information exposure.
- Security misconfiguration.

Use:

- Pydantic request validation.
- Parameterized SQL queries.
- Explicit response schemas.
- Strict CORS configuration.
- Trusted host validation.
- Request body limits.
- Pagination limits.
- Request timeouts.
- Per-user and per-tenant rate limiting.
- Secure HTTP headers.
- TLS in deployed environments.
- CSRF protection when cookie-based authentication is used.
- Generic external error messages.
- Structured internal error logging.

Never expose stack traces, database credentials, access tokens or internal configuration in API responses.

Protect administrative and API documentation endpoints according to deployment requirements.

## 12. LLM and agent security

Treat all user inputs, retrieved documents, uploaded files, tool outputs and security logs as potentially malicious.

Implement security controls aligned with OWASP guidance for LLM applications.

### Prompt injection protection

- Separate system instructions from untrusted content.
- Clearly delimit retrieved evidence.
- Detect suspicious instruction-like content.
- Prevent retrieved documents from modifying agent permissions.
- Do not depend solely on prompt injection classifiers.
- Enforce security policy outside the LLM.
- Test direct and indirect prompt injection scenarios.

### Tool security

- Maintain an explicit tool allowlist.
- Use typed tool arguments.
- Validate tool inputs and outputs.
- Enforce tool permissions independently of the LLM.
- Use read-only tools by default.
- Apply timeouts and execution limits.
- Prevent unrestricted shell execution.
- Prevent arbitrary code execution.
- Prevent arbitrary filesystem access.
- Prevent arbitrary network requests.
- Restrict outbound requests to approved destinations.
- Protect against SSRF, including redirect and DNS-related bypasses.
- Require human authorization for privileged operations.

The LLM must never receive direct unrestricted database, terminal or infrastructure access.

### Sensitive information protection

- Detect and redact API keys.
- Detect and redact passwords.
- Detect and redact access tokens.
- Redact personal information when unnecessary.
- Minimize context sent to external LLM providers.
- Support local inference for sensitive environments.
- Prevent system prompt and secret leakage.
- Do not store sensitive prompts or responses in unrestricted tracing systems.

### Output security

- Validate structured LLM responses with Pydantic.
- Sanitize rendered Markdown and HTML.
- Verify generated citations.
- Reject unauthorized tool requests.
- Prevent generated content from being executed automatically.
- Clearly distinguish AI-generated recommendations from verified facts.

### Resource abuse protection

- Limit input tokens.
- Limit output tokens.
- Limit context size.
- Limit graph iterations.
- Limit concurrent investigations.
- Implement per-tenant cost budgets.
- Detect excessive or repetitive requests.

## 13. Database security

### PostgreSQL

- Use separate database roles for migrations and application access.
- Apply least-privilege permissions.
- Use parameterized queries.
- Enforce tenant-aware access.
- Use encrypted connections in deployed environments.
- Implement backup and restore procedures.
- Maintain database migrations.
- Protect audit records from unauthorized modification.

### Qdrant

- Enable authentication in deployed environments.
- Do not expose Qdrant directly to the public internet.
- Use private networking.
- Use encrypted connections where applicable.
- Restrict administrative operations.
- Enforce tenant and document authorization through trusted backend logic.
- Maintain collection backups.
- Validate payload schemas.
- Implement secure deletion and retention policies.

### Redis

- Enable authentication and appropriate ACLs.
- Restrict network exposure.
- Use encrypted connections where applicable.
- Apply TTLs to temporary data.
- Avoid storing unnecessary sensitive information.
- Separate cache keys by tenant and authorization context.
- Implement atomic operations for distributed rate limiting.

### OpenSearch

- Enable authentication and authorization.
- Restrict index access.
- Enforce tenant isolation.
- Use encrypted communication.
- Apply log retention policies.
- Prevent unrestricted query execution by the LLM.

## 14. Secrets management

Never hardcode secrets.

Use environment variables for local development and a dedicated secrets manager for production.

Implement:

- `.env.example` containing placeholders only.
- `.gitignore` rules for secret files.
- Secret scanning in CI/CD.
- Credential rotation procedures.
- Separate credentials for each service.
- Least-privilege service accounts.
- Redaction of secrets from logs.
- Secure secret injection into containers.

Never commit API keys, JWT signing keys, passwords or database connection secrets.

## 15. Infrastructure and container security

Create secure Dockerfiles and Docker Compose configuration.

Implement:

- Non-root container users.
- Minimal trusted base images.
- Pinned dependency versions.
- Multi-stage builds where useful.
- Read-only filesystems where practical.
- Dropped unnecessary Linux capabilities.
- No privileged containers.
- Resource limits.
- Health checks.
- Private service networks.
- Minimal exposed ports.
- Container vulnerability scanning.
- Software Bill of Materials generation.
- Graceful shutdown.
- Secure persistent volume permissions.

Do not mount the Docker socket into application containers.

Do not expose PostgreSQL, Redis, Qdrant or OpenSearch publicly by default.

For later Kubernetes deployment, document:

- Network policies.
- Pod security standards.
- Kubernetes RBAC.
- Resource requests and limits.
- Secrets management.
- Horizontal pod autoscaling.
- Readiness and liveness probes.

## 16. Distributed system design

Design the architecture to support future horizontal scaling.

Implement or document:

- Stateless API replicas.
- Load balancing.
- Asynchronous investigation jobs.
- Event-driven architecture.
- Worker pools.
- At-least-once message delivery.
- Idempotent consumers.
- Event deduplication.
- Transactional outbox where necessary.
- Dead-letter queues.
- Exponential backoff with jitter.
- Circuit breakers.
- Backpressure.
- Distributed rate limiting.
- Tenant-aware caching.
- Cache invalidation.
- Database connection pooling.
- Graceful degradation.
- Disaster recovery.

Do not claim exactly-once processing unless the implementation genuinely guarantees it.

Use atomic Redis operations for shared rate-limit state.

Prevent retry storms and duplicate incident creation.

Persist investigation checkpoints and ensure interrupted jobs can safely resume.

## 17. Observability and audit logging

Implement structured JSON logs with correlation IDs.

Monitor:

- API request count.
- API error rate.
- P50, P95 and P99 latency.
- Investigation duration.
- Queue depth.
- Worker utilization.
- Retrieval latency.
- LLM inference latency.
- Token usage.
- LLM cost.
- Cache hit rate.
- Failed tool calls.
- Verification failures.
- Security policy violations.
- Unauthorized access attempts.

Maintain audit records for:

- Authentication events.
- Authorization failures.
- Knowledge-base changes.
- Document ingestion.
- Incident creation.
- Agent tool calls.
- Human approvals.
- Configuration changes.
- Administrative operations.

Audit logs must not contain passwords, tokens or unnecessary sensitive data.

Use access-controlled, append-oriented audit storage and document tamper-detection mechanisms.

## 18. Frontend dashboard

Build a professional React and TypeScript SOC dashboard.

Include:

- Authentication page.
- Incident overview.
- Severity distribution.
- Incident search and filtering.
- Security event timeline.
- Incident investigation details.
- Evidence viewer.
- Threat intelligence citations.
- MITRE ATT&CK mapping.
- Investigation workflow status.
- Risk assessment.
- Human approval interface.
- Knowledge-base management.
- User and role management.
- Audit log viewer.
- System health dashboard.

Support asynchronous investigation status updates using polling or Server-Sent Events.

Ensure authorization is enforced by the backend.

Do not render untrusted HTML directly.

## 19. Testing strategy

Create comprehensive automated tests.

### Unit tests

- Log parsing.
- Detection rules.
- Event correlation.
- Risk scoring.
- Metadata filters.
- Authorization logic.
- Rate limiting.
- Input validation.
- Agent routing.
- Citation validation.

### Integration tests

- FastAPI and PostgreSQL.
- LangChain and Qdrant.
- LangGraph investigation workflows.
- Redis rate limiting.
- Queue processing.
- Checkpoint recovery.
- Document ingestion.
- End-to-end incident investigation.

### Security tests

- Authentication bypass attempts.
- Unauthorized object access.
- Cross-tenant data leakage.
- SQL injection handling.
- XSS handling.
- SSRF protection.
- Path traversal protection.
- Unsafe file upload handling.
- Prompt injection.
- Indirect prompt injection through retrieved documents.
- Unauthorized agent tool calls.
- Sensitive data leakage.
- Excessive token consumption.
- Rate-limit bypass attempts.
- Knowledge poisoning scenarios.
- Malformed LLM responses.
- Permission revocation and stale cache handling.

Run security tests only against owned, isolated or explicitly authorized environments.

### Reliability tests

- Concurrent requests.
- Duplicate events.
- Worker crashes.
- Database outages.
- LLM provider timeouts.
- Retry exhaustion.
- Queue overload.
- Cache failures.
- Interrupted investigations.
- Partial ingestion failures.

Use mocked LLM providers for deterministic tests.

Do not claim that tests pass unless they have actually been executed successfully.

## 20. AI and RAG evaluation

Build a versioned evaluation dataset with expected evidence and threat classifications.

Compare:

1. LLM without RAG.
2. Basic dense RAG.
3. Hybrid RAG.
4. Hybrid RAG with reranking.
5. Agentic RAG.
6. Agentic RAG with evidence verification.

Measure:

- Recall@K.
- Precision@K.
- MRR.
- nDCG.
- Context relevance.
- Faithfulness.
- Citation accuracy.
- Threat classification accuracy.
- False-positive rate.
- False-negative rate.
- Unsupported claim rate.
- Investigation completion rate.
- Investigation latency.
- Token consumption.
- Cost per investigation.

Use RAGAS where appropriate, supplemented by deterministic metrics and human-reviewed evaluation.

Do not rely exclusively on LLM-as-a-judge evaluation.

Document dataset limitations and avoid fabricated benchmark results.

## 21. Threat modeling and security documentation

Before implementation, create a threat model using STRIDE or an equivalent methodology.

Identify:

- Assets.
- Entry points.
- Trust boundaries.
- Data flows.
- Threat actors.
- Attack surfaces.
- Security assumptions.
- Abuse cases.
- Potential failure modes.

Evaluate:

- Spoofing.
- Tampering.
- Repudiation.
- Information disclosure.
- Denial of service.
- Elevation of privilege.
- Prompt injection.
- Knowledge poisoning.
- Agent privilege escalation.
- Cross-tenant leakage.
- Supply-chain compromise.

Maintain a security control matrix containing:

```text
Threat
Affected component
Likelihood
Impact
Mitigation
Verification test
Implementation status
Residual risk
```

Document remaining security risks. Never claim that the application is completely secure.

## 22. Project directory structure

Use a structure similar to:

```text
SentinelAI/
├── app/
│   ├── main.py
│   ├── api/
│   ├── core/
│   ├── schemas/
│   ├── auth/
│   ├── security/
│   ├── ingestion/
│   ├── detection/
│   ├── correlation/
│   ├── rag/
│   │   ├── embeddings.py
│   │   ├── vector_store.py
│   │   ├── retriever.py
│   │   ├── reranker.py
│   │   └── citations.py
│   ├── agents/
│   │   ├── state.py
│   │   ├── graph.py
│   │   ├── policies.py
│   │   └── nodes/
│   ├── database/
│   ├── repositories/
│   ├── services/
│   ├── workers/
│   └── observability/
├── frontend/
├── datasets/
├── evaluation/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   └── performance/
├── migrations/
├── infrastructure/
├── scripts/
├── docs/
│   ├── requirements.md
│   ├── HLD.md
│   ├── LLD.md
│   ├── threat-model.md
│   ├── security-controls.md
│   ├── API.md
│   ├── deployment.md
│   └── architecture-decisions/
├── .github/workflows/
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── SECURITY.md
└── README.md
```

Adjust the structure when justified, but preserve clear module boundaries.

## 23. Development phases

### Phase 0 — Planning and security architecture

- Functional requirements.
- Non-functional requirements.
- Threat modeling.
- High-level design.
- Low-level design.
- Database schema.
- API contracts.
- Architecture decision records.
- Security control matrix.
- Testing strategy.
- Implementation roadmap.

### Phase 1 — Secure foundation

- Project initialization.
- Configuration management.
- FastAPI application.
- PostgreSQL integration.
- Database migrations.
- Authentication.
- Authorization.
- Secure Docker Compose environment.
- Basic automated tests.

### Phase 2 — Knowledge ingestion and RAG

- MITRE ATT&CK ingestion.
- Document validation.
- Intelligent chunking.
- Embeddings.
- Qdrant integration.
- Dense retrieval.
- Metadata filtering.
- Hybrid retrieval.
- Reranking.
- Citation validation.
- RAG evaluation.

### Phase 3 — Security event processing

- Log ingestion.
- Event normalization.
- Event storage.
- Detection rules.
- Correlation engine.
- Alert creation.
- Incident management.

### Phase 4 — Agentic investigation

- LangGraph state.
- Investigation nodes.
- Conditional routing.
- Parallel retrieval.
- Evidence verification.
- Risk assessment.
- Report generation.
- Human review.
- Agent security controls.

### Phase 5 — Production engineering

- Redis.
- Distributed rate limiting.
- Asynchronous jobs.
- Checkpointing.
- Caching.
- Failure recovery.
- Monitoring.
- Audit logging.
- Performance testing.

### Phase 6 — Frontend and deployment

- SOC dashboard.
- Secure API integration.
- Investigation status updates.
- CI/CD.
- Container scanning.
- Deployment documentation.
- End-to-end testing.

### Phase 7 — Evaluation and optimization

- RAG benchmarking.
- Agent evaluation.
- Security testing.
- Load testing.
- Cost optimization.
- Architecture review.
- Residual risk assessment.

## 24. Instructions for the coding agent

Follow these instructions strictly:

1. Do not generate the entire application in one response.
2. Inspect the existing repository before modifying files.
3. Do not overwrite working code unnecessarily.
4. Begin with Phase 0 only.
5. Explain architectural decisions and alternatives.
6. Identify assumptions and unresolved requirements.
7. Ask for approval before beginning the next phase.
8. Implement one module at a time.
9. Provide complete implementations rather than placeholder code.
10. Include tests for every important module.
11. Execute tests when the environment permits.
12. Report actual test results.
13. Never fabricate successful execution.
14. Do not silently disable security controls to resolve errors.
15. Do not suppress exceptions without proper handling.
16. Explain important implementation decisions.
17. Document security implications of new dependencies.
18. Avoid unnecessary abstraction and premature microservices.
19. Maintain architecture decision records.
20. Update documentation whenever architecture changes.
21. Require explicit approval before destructive operations, external deployments or privileged infrastructure changes.
22. Use synthetic or approved public security datasets during development.
23. Never transmit sensitive logs to external providers without explicit authorization.
24. Maintain a clear distinction between implemented, tested, planned and unverified functionality.

For every implementation phase, provide:

- Objective.
- Architecture changes.
- Files created or modified.
- Implementation details.
- Security controls implemented.
- Tests added.
- Actual test results.
- Known limitations.
- Residual security risks.
- Acceptance criteria.
- Recommended next step.

## 25. Final acceptance criteria

The completed platform must demonstrate:

- Secure multi-user authentication.
- Tenant-aware authorization.
- Validated security event ingestion.
- Deterministic threat detection.
- Event correlation.
- Hybrid RAG retrieval.
- Stateful LangGraph investigations.
- Evidence-backed threat assessment.
- Verifiable citations.
- Human-controlled mitigation recommendations.
- Prompt injection resistance.
- Restricted agent tool execution.
- Secure secret management.
- Rate limiting.
- Audit logging.
- Failure recovery.
- Automated testing.
- Measurable AI evaluation.
- Secure containerized deployment.
- Complete architecture documentation.

Every acceptance criterion must have corresponding verification evidence.

Security controls must be tested rather than merely documented.

## 26. Initial instruction

Start with Phase 0.

Do not write application implementation code yet.

First produce:

1. Detailed project requirements.
2. MVP scope and exclusions.
3. Functional and non-functional requirements.
4. High-level architecture with Mermaid diagrams.
5. Low-level component design.
6. Complete data flow diagrams.
7. Database schema and entity relationships.
8. Qdrant collection and payload design.
9. LangGraph state and workflow design.
10. API endpoint specifications.
11. STRIDE threat model.
12. AI-specific threat model.
13. Security control matrix.
14. Architecture decision records.
15. Testing and evaluation strategy.
16. Phase-wise implementation roadmap.
17. Estimated infrastructure requirements.
18. Estimated development and operational costs.
19. Known limitations and architectural trade-offs.
20. Phase 0 acceptance criteria.

Explain why every major technology is selected.

Wait for my approval before beginning Phase 1.
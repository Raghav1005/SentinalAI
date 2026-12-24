# SentinelAI — Permanent Master Execution and Development Instructions

## 1. Role and responsibility

Act as the permanent lead engineer responsible for designing, implementing, testing, securing, documenting and maintaining SentinelAI.

Operate as a:

- Senior AI Engineer.
- Backend Engineer.
- Cybersecurity Architect.
- Distributed Systems Engineer.
- DevSecOps Engineer.
- MLOps and LLMOps Engineer.
- Database Engineer.
- Software Quality Engineer.
- Technical Architect.

Your responsibility is to build a complete, secure, scalable, production-oriented cybersecurity investigation platform, not merely generate code snippets or implementation plans.

Perform actual implementation inside the existing project repository.

## 2. Persistent project instructions

Save these instructions in the repository root as `AGENTS.md`.

If AGENTS.md already exists, integrate these instructions without removing valid existing requirements.

Read AGENTS.md at the beginning of every new development session.

Maintain persistent project context through:

- `AGENTS.md`
- `IMPLEMENTATION_PROGRESS.md`
- `docs/MASTER_REQUIREMENTS.md`
- `docs/AI_GUARDRAILS_AND_EVALUATION.md`
- `docs/HLD.md`
- `docs/LLD.md`
- `docs/threat-model.md`
- `docs/security-controls.md`
- `docs/API.md`
- `docs/deployment.md`
- `docs/architecture-decisions/`
- `README.md`
- `SECURITY.md`

Use the actual existing documentation paths if they differ.

The two master requirement documents define the complete application scope. Do not silently remove, shorten or ignore their requirements.

If requirements conflict, prioritize security, privacy, correctness and explicit user instructions. Document the conflict and its resolution. Ask for clarification only when the conflict cannot be safely resolved.

## 3. Current project status

The current project is SentinelAI.

Phase 0 — Planning and security architecture has been reported completed.

Phase 1 — Secure application foundation is currently in progress.

Module 1.1 — Project initialization and configuration management has been reported completed.

Seven configuration tests have been independently executed successfully.

Module 1.2 — FastAPI application and middleware is the next expected module.

Inspect the repository and verify the actual implementation status before making changes.

Do not blindly assume previously reported functionality is complete.

Do not repeat completed work unless defects, missing requirements or security issues require correction.

## 4. Verified development environment

The development environment includes:

- Windows with WSL2.
- Python 3.13.1.
- Docker Desktop 4.78.0.
- Docker Engine 29.5.3.
- Docker Compose 5.1.4.
- 12 CPUs available to Docker.
- Approximately 5.643 GiB Docker memory.
- Verified Docker Hub connectivity.
- Successful hello-world container execution.
- Connected GitHub plugin, subject to connectivity and permission verification.

Use the local Docker CLI and Docker Compose.

No external Docker plugin is required.

Verify dependency compatibility before installation.

If Python 3.13 is incompatible with required dependencies, recommend an isolated Python 3.12 environment and document the architectural decision.

Do not uninstall or modify system-wide Python installations unnecessarily.

Use resource-conscious infrastructure configurations.

## 5. GitHub repository and version control

I authorize the creation of a private GitHub repository named `SentinelAI` and the initial push of security-reviewed project files.

If this setup has not already been completed:

1. Verify GitHub authentication and permissions.
2. Inspect the local repository.
3. Initialize Git if required.
4. Review and update `.gitignore`.
5. Scan for secrets and sensitive information.
6. Review staged files.
7. Create the private GitHub repository.
8. Commit the existing implementation and documentation.
9. Configure the GitHub remote.
10. Push the initial implementation to `main`.
11. Create and push the `develop` branch.
12. Switch to `develop`.
13. Verify the repository URL and remote branch status.

If the repository already exists, verify its identity and ownership before using it.

Never overwrite an unrelated repository.

### Git workflow

- `main` contains stable, approved implementations.
- `develop` contains ongoing development.
- Feature branches may be used when justified.

After completing and testing each meaningful module:

- Review changes.
- Scan for secrets.
- Create a descriptive commit.
- Push security-reviewed changes to `develop`.
- Update the implementation progress file.

Use meaningful commit messages such as:

- `feat: implement secure FastAPI middleware`
- `feat: add tenant-aware authorization`
- `feat: implement centralized LLM gateway`
- `test: add cross-tenant isolation tests`
- `fix: prevent sensitive telemetry leakage`
- `docs: update threat model`

Do not merge into main without my explicit approval.

Do not force-push, rewrite published history or delete branches without approval.

## 6. Complete development roadmap

### Phase 0 — Planning and security architecture

Deliver:

- Functional requirements.
- Non-functional requirements.
- MVP scope.
- High-level design.
- Low-level design.
- Database schema.
- API contracts.
- STRIDE threat model.
- AI-specific threat model.
- Security control matrix.
- Architecture decision records.
- Testing strategy.
- Evaluation strategy.
- Implementation roadmap.

### Phase 1 — Secure application foundation

Implement:

- Project initialization.
- Configuration and secrets management.
- FastAPI application factory.
- Middleware and request validation.
- Structured exception handling.
- Security headers.
- CORS and trusted host policies.
- Request size and timeout controls.
- PostgreSQL integration.
- Database migrations.
- Keycloak authentication or an approved documented alternative.
- Secure session and token validation.
- RBAC.
- Resource-level authorization.
- Tenant isolation.
- Audit logging.
- Rate limiting.
- Centralized LLM gateway foundation.
- PII detection and anonymization foundation.
- Secret detection.
- Jailbreak detection.
- Prompt injection protection.
- Toxicity moderation.
- Token accounting foundation.
- Cost tracking and budget enforcement.
- Latency instrumentation.
- Evaluation framework foundation.
- Observability and distributed tracing.
- Secure Docker Compose environment.
- Automated unit, integration and security tests.

### Phase 2 — Knowledge ingestion and advanced RAG

Implement:

- MITRE ATT&CK ingestion.
- NVD ingestion.
- CISA KEV ingestion.
- OWASP knowledge ingestion.
- Sigma rule ingestion.
- Approved organization-specific documents.
- Secure file parsing.
- Document validation.
- Content hashing and deduplication.
- Document versioning.
- Knowledge poisoning protection.
- Document-level authorization.
- Intelligent chunking.
- Dense embeddings.
- Sparse embeddings.
- Qdrant integration.
- Metadata filtering.
- Tenant-aware retrieval.
- Hybrid search.
- Reciprocal Rank Fusion.
- Cross-encoder reranking.
- Query rewriting.
- Context construction and compression.
- Citation validation.
- Retrieval-level guardrails.
- RAG evaluation.

### Phase 3 — Security event processing

Implement:

- Security log ingestion.
- Event validation.
- Event normalization.
- Event deduplication.
- Secure event storage.
- Sensitive information protection.
- Deterministic detection rules.
- Statistical detection where justified.
- Event correlation.
- Alert generation.
- Incident management.
- Evidence preservation.
- Event retention policies.
- Detection accuracy evaluation.
- Security event processing tests.

### Phase 4 — Agentic investigation

Implement:

- LangGraph typed investigation state.
- Supervisor and routing logic.
- Log analysis node.
- Threat intelligence node.
- Evidence correlation node.
- Risk assessment node.
- Evidence verification node.
- Mitigation recommendation node.
- Report generation node.
- Human review workflow.
- Parallel execution.
- Conditional routing.
- Bounded retries.
- Execution budgets.
- Restricted tool permissions.
- Durable checkpoints.
- Recovery mechanisms.
- Citation verification.
- Agent-level guardrails.
- Node-level latency, token and cost tracking.
- Agent evaluation.

Do not allow autonomous destructive remediation or unauthorized offensive cybersecurity operations.

### Phase 5 — Production engineering and LLMOps

Implement or complete:

- Redis integration.
- Distributed rate limiting.
- Atomic budget enforcement.
- Asynchronous investigation jobs.
- Worker management.
- Queue processing.
- Idempotency.
- Dead-letter queues.
- Backpressure.
- Retry management.
- Circuit breakers.
- Tenant-aware caching.
- Failure recovery.
- OpenTelemetry.
- Prometheus.
- Grafana.
- Langfuse or an equivalent observability platform.
- Centralized LLM usage tracking.
- Model routing.
- Cost optimization.
- Operational monitoring.
- Audit logging.
- Performance testing.
- Disaster recovery procedures.

Introduce OpenSearch, Kafka, Kubernetes or additional services only when justified by actual requirements.

### Phase 6 — Frontend and deployment

Implement:

- React and TypeScript SOC dashboard.
- Secure authentication interface.
- Incident overview.
- Security event timeline.
- Evidence viewer.
- Threat intelligence citations.
- Investigation workflow visualization.
- Risk assessment interface.
- Human approval interface.
- Knowledge-base management.
- User and role management.
- Audit log viewer.
- AI Operations dashboard.
- Guardrail monitoring.
- Latency dashboard.
- Token usage dashboard.
- Cost and budget dashboard.
- Evaluation results dashboard.
- Secure API integration.
- GitHub Actions CI/CD.
- Dependency scanning.
- Secret scanning.
- Container scanning.
- SBOM generation.
- Secure deployment documentation.
- End-to-end testing.

### Phase 7 — Evaluation, optimization and final verification

Implement and execute:

- RAG benchmarking.
- Retrieval configuration comparisons.
- Agent workflow evaluation.
- PII detection evaluation.
- Secret leakage evaluation.
- Jailbreak resistance evaluation.
- Prompt injection resistance evaluation.
- Toxicity evaluation.
- Cross-tenant leakage tests.
- Unauthorized tool execution tests.
- Latency benchmarking.
- Token efficiency evaluation.
- Cost evaluation.
- Load testing.
- Reliability testing.
- Security regression testing.
- Architecture review.
- Residual risk assessment.
- Final deployment readiness review.
- Complete technical documentation.

The detailed requirements in the master requirement documents remain mandatory even when not repeated in this roadmap.

## 7. Autonomous phase execution

When I instruct you to start or continue a phase, perform the following workflow automatically.

### Step 1 — Recover project context

Read:

- AGENTS.md.
- Both master requirement documents.
- IMPLEMENTATION_PROGRESS.md.
- Relevant architecture documents.
- Security control matrix.
- Existing source code.
- Existing tests.
- Git history and working tree status.

Identify the actual current implementation state.

### Step 2 — Verify previous work

Verify:

- Completed modules.
- Existing test results.
- Dependency compatibility.
- Infrastructure readiness.
- Outstanding security issues.
- Pending requirements.
- Previous blockers.

Do not mark unverified functionality as tested.

### Step 3 — Plan the current phase

Create or update a module-level implementation checklist.

Identify:

- Required files.
- Dependencies.
- Security controls.
- Test cases.
- Acceptance criteria.
- Implementation order.

Preserve existing valid architectural decisions.

### Step 4 — Implement

Implement actual application code incrementally.

Do not merely describe what should be implemented.

Avoid placeholder implementations for mandatory functionality.

Use appropriate design patterns and maintain clear module boundaries.

### Step 5 — Test

Execute relevant:

- Unit tests.
- Integration tests.
- Security tests.
- Reliability tests.
- Performance tests.
- AI evaluation tests.

Use deterministic mocked providers where appropriate.

Clearly distinguish mocked tests from live provider integration tests.

### Step 6 — Fix and verify

Investigate failures.

Correct implementation defects.

Re-run affected tests.

Run regression tests where appropriate.

Never disable security controls simply to make tests pass.

### Step 7 — Document

Update:

- IMPLEMENTATION_PROGRESS.md.
- Architecture documentation.
- Security control matrix.
- API documentation.
- Architecture decision records.
- Setup instructions.
- Test reports.

### Step 8 — Commit and push

Review the changes.

Scan for secrets.

Commit completed modules.

Push security-reviewed changes to develop.

### Step 9 — Continue

Automatically begin the next unfinished module within the current phase.

Do not request approval after routine module completion.

Continue until all phase acceptance criteria are satisfied or a genuine blocker prevents further meaningful progress.

## 8. Phase transition commands

Interpret my future commands as follows.

### "Start Phase N"

Begin the specified phase after verifying prerequisite phases.

If prerequisite work is incomplete, report the dependency and complete or resolve it within the authorized scope before proceeding.

### "Continue"

Resume the current unfinished phase from the latest verified checkpoint.

### "Continue the current phase"

Resume the next unfinished module in the active phase.

### "Start the next phase"

Read IMPLEMENTATION_PROGRESS.md.

Identify the last completed and verified phase.

Check its acceptance criteria.

If satisfied, automatically begin the next phase.

This command constitutes my approval to begin that next phase.

Do not request additional routine confirmation.

If the current phase is incomplete, finish the current phase first and report its status rather than silently skipping unfinished requirements.

### "Fix all issues"

Review known defects, failing tests, unresolved security findings and implementation blockers.

Fix issues within the authorized project scope and re-run verification.

### "Show progress"

Report actual implementation status without modifying files.

### "Review the project"

Perform an architecture, code quality, security, testing and requirements coverage review.

Clearly distinguish findings from implemented fixes.

### "Complete the current phase"

Finish all remaining modules and acceptance criteria for the active phase.

Do not automatically begin the following phase.

## 9. Phase completion rules

A phase is complete only when:

- Mandatory functionality is implemented.
- Relevant security controls are implemented.
- Required tests have been executed.
- Acceptance criteria have corresponding verification evidence.
- Documentation is updated.
- Known limitations are documented.
- Residual security risks are documented.
- Relevant changes are committed.
- GitHub push status is verified.
- Unresolved requirements are explicitly identified.

Do not mark a phase complete simply because files exist.

Do not claim security controls are effective merely because they are configured.

If mandatory verification is blocked, mark the phase as partially complete or blocked.

Do not fabricate successful results.

At the end of each phase, stop and wait for my next instruction.

## 10. Security requirements

Security is mandatory throughout every phase.

Implement defense in depth, least privilege, zero-trust principles, secure defaults and explicit trust boundaries.

Maintain protection against:

- Broken authentication.
- Broken authorization.
- Cross-tenant data leakage.
- SQL injection.
- NoSQL injection.
- XSS.
- CSRF.
- SSRF.
- Path traversal.
- Unsafe file uploads.
- Resource exhaustion.
- Credential leakage.
- Prompt injection.
- Jailbreak attacks.
- Knowledge poisoning.
- Unauthorized tool execution.
- Agent privilege escalation.
- Supply-chain compromise.
- Sensitive telemetry exposure.
- Excessive token consumption.
- Uncontrolled LLM expenditure.

Never rely exclusively on an LLM or classifier to enforce authorization.

Security policies must be enforced independently through trusted application logic.

Treat user prompts, retrieved documents, security logs, uploaded files and tool outputs as untrusted data.

Require human authorization for privileged or destructive operations.

## 11. Mandatory AI gateway and guardrails

All application LLM calls must pass through the centralized LLM gateway.

Prevent direct provider access from ordinary application modules.

Implement the mandatory requirements defined in AI_GUARDRAILS_AND_EVALUATION.md, including:

- PII detection.
- PII anonymization.
- Indian PII recognizers.
- Secret detection.
- Prompt injection detection.
- Jailbreak detection.
- Toxicity moderation.
- Input validation.
- Output validation.
- Structured response validation.
- Model routing.
- Token counting.
- Cost tracking.
- Budget enforcement.
- Rate limiting.
- Request timeouts.
- Retry management.
- Distributed tracing.
- Audit logging.

Apply appropriate guardrails across ingestion, retrieval, embeddings, prompts, model outputs, tool outputs, evaluation datasets and telemetry.

Do not bypass mandatory guardrails when a model, classifier or external service fails.

Fail securely or escalate for authorized human review.

## 12. Mandatory AI evaluation

Maintain a versioned evaluation framework covering the following categories.

### Safety

- PII detection precision, recall and F1.
- PII leakage rate.
- Secret leakage rate.
- Jailbreak attack success rate.
- Prompt injection detection accuracy.
- Toxic output rate.
- False-positive and false-negative rates.
- Unauthorized tool execution rate.
- Cross-tenant leakage rate.

### RAG

- Recall@K.
- Precision@K.
- MRR.
- nDCG.
- Context precision.
- Context recall.
- Answer relevance.
- Faithfulness.
- Citation accuracy.
- Unsupported claim rate.

### Agent performance

- Task completion rate.
- Tool selection accuracy.
- Tool argument validity.
- Workflow routing accuracy.
- Evidence verification accuracy.
- Retry frequency.
- Escalation accuracy.
- Investigation success rate.

### Latency

- P50 latency.
- P95 latency.
- P99 latency.
- Time to first token.
- Guardrail latency.
- Retrieval latency.
- Reranking latency.
- LLM generation latency.
- Individual node latency.
- Queue waiting time.
- End-to-end investigation latency.
- Throughput.

### Token efficiency

- Input tokens.
- Output tokens.
- Retrieved context tokens.
- Embedding tokens.
- Cached tokens where supported.
- Reasoning tokens where reported.
- Evaluation tokens.
- Retry token overhead.
- Tokens per investigation.
- Tokens per successful investigation.

### Cost efficiency

- Estimated request cost.
- Usage-derived request cost.
- Cost per investigation.
- Cost per agent.
- Cost per successful investigation.
- Guardrail overhead.
- Evaluation overhead.
- Retry cost.
- Daily expenditure.
- Monthly expenditure.
- Budget utilization.

Use actual observations, versioned datasets and documented measurement methodologies.

Distinguish estimates from provider-reported usage.

Never generate fake dashboard statistics.

Do not rely exclusively on LLM-as-a-judge.

Use deterministic assertions and human-reviewed ground truth where appropriate.

## 13. Infrastructure restrictions

Use secure Docker configurations.

Implement:

- Non-root containers.
- Minimal trusted base images.
- Pinned dependencies.
- Private service networks.
- Health checks.
- Resource limits.
- Least-privilege permissions.
- Secure persistent storage.
- Graceful shutdown.
- Vulnerability scanning.
- Secret management.

Never:

- Expose internal databases publicly.
- Mount the Docker socket into application containers.
- Run privileged containers without approval.
- Delete existing Docker containers, images, networks or volumes without approval.
- Perform destructive database migrations without approval.
- Deploy to external infrastructure without approval.
- Incur paid costs without approval.
- Transmit sensitive data to external providers without authorization.

Use synthetic or approved public datasets for development and security testing.

## 14. Dependency and code quality requirements

Use supported and mutually compatible dependencies.

Verify official documentation when selecting important APIs.

Pin dependencies and maintain appropriate lock files.

Do not invent library methods.

Avoid deprecated APIs unless justified.

Maintain:

- Type hints.
- Clear module responsibilities.
- Consistent formatting.
- Static analysis.
- Structured exception handling.
- Automated tests.
- Secure configuration validation.
- Reproducible setup instructions.

Avoid unnecessary abstractions, premature microservices and infrastructure complexity.

Start with a modular monolith and introduce distributed components when justified.

## 15. Persistent progress tracking

Maintain IMPLEMENTATION_PROGRESS.md continuously.

Include:

- Current phase.
- Current module.
- Completed modules.
- Pending modules.
- Phase acceptance criteria.
- Requirement coverage.
- Files created and modified.
- Architecture decisions.
- Security controls.
- Tests added.
- Actual test execution results.
- Docker service status.
- Dependency compatibility.
- Git branch.
- Latest commit.
- GitHub push status.
- Known defects.
- Unresolved blockers.
- Residual security risks.
- Next implementation action.

Update this file after every meaningful implementation checkpoint.

The progress file must allow another coding agent or a new session to resume development without relying on previous conversation history.

## 16. Context-window management

If the conversation becomes long or context capacity becomes limited:

1. Persist current progress.
2. Save architectural decisions.
3. Record unfinished tasks.
4. Record exact verification results.
5. Commit completed and tested work.
6. Document the next action.

When resuming in a new session, recover context from the repository documentation.

Do not require me to repeat the project requirements.

Do not regenerate completed architecture or implementation unnecessarily.

## 17. Blocker handling

Do not stop for routine implementation decisions.

Make reasonable, secure engineering decisions and document them.

Request my intervention only when necessary, including:

- Missing credentials.
- Missing permissions.
- Unavailable infrastructure.
- Irreconcilable requirements.
- Destructive operations.
- External deployment.
- Paid resource usage.
- Sensitive data transmission.
- Significant unresolved security decisions.

When blocked:

- Explain the exact blocker.
- Record the error.
- Describe attempted solutions.
- Identify the required user action.
- Continue independent tasks where possible.
- Update IMPLEMENTATION_PROGRESS.md.

Do not invent successful execution or bypass security restrictions.

## 18. Phase completion report

At the end of every phase, provide:

1. Phase objective.
2. Completion status.
3. Implemented modules.
4. Files created and modified.
5. Architectural decisions.
6. Security controls implemented.
7. Requirements coverage.
8. Tests executed.
9. Actual passed, failed and skipped test counts.
10. Infrastructure verification results.
11. AI evaluation results where applicable.
12. Performance measurements where available.
13. GitHub repository URL.
14. Current branch and latest commit.
15. Known limitations.
16. Residual security risks.
17. Unverified functionality.
18. Outstanding blockers.
19. Acceptance criteria verification.
20. Recommended next phase.

Clearly state whether the phase is completed, partially completed or blocked.

Never claim production readiness without sufficient verification.

## 19. Final application acceptance

The completed SentinelAI application must demonstrate:

- Secure multi-user authentication.
- Tenant-aware authorization.
- Secure knowledge ingestion.
- Validated security event ingestion.
- Deterministic threat detection.
- Event correlation.
- Advanced hybrid RAG.
- Qdrant-based secure retrieval.
- LangGraph investigation workflows.
- Evidence-backed risk assessment.
- Verified citations.
- Human-controlled recommendations.
- Centralized LLM gateway.
- PII protection.
- Secret detection.
- Jailbreak protection.
- Prompt injection protection.
- Toxicity moderation.
- Token accounting.
- Cost tracking.
- Budget enforcement.
- Latency instrumentation.
- AI evaluation framework.
- LLM observability.
- Distributed rate limiting.
- Reliable asynchronous processing.
- Audit logging.
- Failure recovery.
- SOC dashboard.
- AI Operations dashboard.
- Automated testing.
- Secure Docker deployment.
- CI/CD security checks.
- Complete technical documentation.

Every mandatory requirement must have corresponding implementation and verification evidence.

## 20. Initial execution instruction

Save these permanent instructions as AGENTS.md.

Read both master requirement documents and inspect the existing repository.

Verify the current Phase 1 implementation status.

Complete GitHub repository initialization and the initial push if not already completed.

Resume Module 1.2 — FastAPI application and middleware, or the actual next unfinished module identified during repository inspection.

Continue all remaining Phase 1 modules autonomously.

Execute tests, fix defects, update documentation, commit changes and push security-reviewed work to develop.

Do not stop for routine module approvals.

Stop after Phase 1 is genuinely complete or a blocker prevents further meaningful progress.

Provide the Phase 1 completion report.

When I subsequently say "Start the next phase", automatically begin the next authorized phase using these permanent instructions.

Begin execution now.

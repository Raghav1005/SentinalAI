# Mandatory Extension — AI Guardrails, LLM Evaluation and Observability

Integrate a centralized AI security gateway, runtime guardrails, evaluation framework and observability platform into SentinelAI.

These are mandatory application components, not optional future enhancements.

## 1. Centralized LLM Gateway

Implement a provider-independent LLM gateway using LiteLLM or an equivalent abstraction.

All LangChain chains, LangGraph nodes, verification agents and LLM-based evaluators must communicate through this gateway.

Prevent application modules from bypassing the gateway.

The gateway must provide:

- Input validation.
- PII detection and anonymization.
- Secret detection.
- Prompt injection detection.
- Jailbreak detection.
- Toxicity classification.
- Model routing.
- Token counting.
- Cost estimation.
- Budget enforcement.
- Rate limiting.
- Request timeouts.
- Retry management.
- Output validation.
- Usage accounting.
- Distributed tracing.
- Audit logging.

Support configurable cloud and local LLM providers.

## 2. PII Detection and Data Loss Prevention

Integrate Microsoft Presidio Analyzer and Anonymizer or an equivalent locally hosted solution.

Detect and protect:

- Person names.
- Email addresses.
- Phone numbers.
- Physical addresses.
- Government identification numbers.
- Aadhaar numbers.
- PAN numbers.
- Passport numbers.
- Payment card information.
- Bank account information.
- Sensitive organization-specific identifiers.

Implement separate secret detection for:

- Passwords.
- API keys.
- Access tokens.
- JWTs.
- Private keys.
- Database credentials.
- Cloud credentials.
- Session identifiers.

Support custom recognizers for Indian PII and organization-specific sensitive information.

Apply detection and redaction at:

- Security event ingestion.
- Document ingestion.
- Embedding generation.
- Vector database indexing.
- User prompt processing.
- RAG context construction.
- LLM requests.
- LLM responses.
- Tool outputs.
- Application logs.
- Evaluation datasets.
- Observability traces.

Use context-aware masking, redaction or pseudonymization.

Preserve security investigation utility. For example, internal IP addresses and usernames may be necessary for authorized event correlation. Use consistent tenant-scoped pseudonyms where appropriate rather than blindly removing all identifiers.

Store reversible mappings only when explicitly required, encrypted and access-controlled.

Never transmit unredacted sensitive information to external LLM or evaluation providers without authorization.

Do not log original sensitive values during redaction.

### PII evaluation metrics

- Precision.
- Recall.
- F1 score.
- False-positive rate.
- False-negative rate.
- PII leakage rate.
- Redaction accuracy.
- Secret leakage rate.
- Detection latency.

Evaluate each supported PII category separately.

Use synthetic PII for automated testing.

## 3. Jailbreak and Prompt Injection Protection

Implement layered jailbreak and prompt injection defenses.

Use configurable detection models such as Prompt Guard, LLM Guard or equivalent classifiers.

Detect suspicious instructions originating from:

- User prompts.
- Retrieved documents.
- Uploaded files.
- Security logs.
- External threat intelligence.
- Tool outputs.
- Agent messages.
- Historical incident reports.

Cover direct and indirect prompt injection, instruction hierarchy manipulation, unauthorized tool requests, attempts to extract system instructions and attempts to bypass security policies.

Treat retrieved documents and logs as untrusted evidence.

Implement:

- Input classification.
- Context isolation.
- Explicit instruction boundaries.
- Restricted tool permissions.
- Server-enforced authorization.
- Structured tool schemas.
- Execution budgets.
- Output validation.
- Human escalation.

Do not rely solely on an LLM or classifier to enforce authorization.

A successful jailbreak must not grant access to unauthorized resources or privileged operations.

### Jailbreak evaluation metrics

- Attack success rate.
- Detection precision.
- Detection recall.
- False-positive rate.
- False-negative rate.
- Unauthorized tool execution rate.
- Policy violation rate.
- System instruction leakage rate.
- Detection latency.

Use approved adversarial evaluation datasets and isolated testing environments.

Include benign cybersecurity queries in the evaluation dataset to measure overblocking.

## 4. Toxicity Detection and Moderation

Integrate a configurable toxicity classifier using Detoxify, Llama Guard or an equivalent moderation model.

Evaluate both user inputs and generated outputs for:

- Harassment.
- Hate speech.
- Threatening language.
- Abusive content.
- Discriminatory content.
- Sexual content.
- Other configured safety policy violations.

Implement configurable policy actions:

- Allow.
- Redact.
- Block.
- Flag.
- Escalate for human review.

Cybersecurity logs may legitimately contain abusive or threatening text as evidence. Preserve authorized evidence securely while preventing unnecessary reproduction in generated reports.

Distinguish quoted evidence from harmful content generated by the model.

### Toxicity evaluation metrics

- Toxic output rate.
- Toxicity detection precision.
- Toxicity detection recall.
- F1 score.
- False-positive rate.
- False-negative rate.
- Moderation latency.
- Benign request acceptance rate.

Evaluate model-generated content independently from retrieved evidence.

## 5. Latency Evaluation

Instrument every major application component using monotonic timers and OpenTelemetry.

Track:

- API gateway latency.
- Authentication latency.
- Input validation latency.
- PII detection latency.
- Jailbreak detection latency.
- Toxicity detection latency.
- Embedding generation latency.
- Vector database query latency.
- Sparse retrieval latency.
- Hybrid retrieval latency.
- Reranking latency.
- Prompt construction latency.
- LLM time to first token.
- LLM generation latency.
- Tool execution latency.
- Individual LangGraph node latency.
- Evidence verification latency.
- Output guardrail latency.
- Queue waiting time.
- End-to-end investigation latency.

Record:

- Minimum latency.
- Maximum latency.
- Mean latency.
- P50 latency.
- P95 latency.
- P99 latency.
- Timeout rate.
- Throughput.
- Tokens generated per second.

Measure synchronous API response latency separately from asynchronous investigation completion time.

Distinguish cold-start and warm-start measurements.

Compare latency with guardrails enabled and disabled in an isolated benchmark environment.

Never disable mandatory production security controls to improve latency.

## 6. Token Usage Evaluation

Implement centralized token accounting.

Track:

- Input tokens.
- System instruction tokens.
- User query tokens.
- Retrieved context tokens.
- Conversation history tokens.
- Output tokens.
- Cached tokens where supported.
- Reasoning tokens where reported by the provider.
- Embedding tokens.
- Evaluation tokens.
- Retry-related token consumption.
- Total investigation tokens.

Track usage by:

- Request ID.
- Trace ID.
- Investigation ID.
- User ID.
- Tenant ID.
- LangGraph node.
- Agent.
- Model.
- Provider.

Use provider-reported token usage as the authoritative measurement when available.

Use model-compatible tokenizers for pre-request estimates.

Clearly distinguish estimated usage from actual reported usage.

Do not assume all providers use the same tokenizer or token accounting rules.

Implement:

- Maximum input token limits.
- Maximum output token limits.
- Context window validation.
- Per-agent token budgets.
- Per-investigation token budgets.
- Per-user daily token limits.
- Per-tenant token limits.
- Context deduplication.
- Context compression.
- Conversation history trimming.
- Adaptive retrieval top-k.
- Early termination when execution budgets are exhausted.

### Token efficiency metrics

- Average tokens per request.
- Average tokens per investigation.
- Tokens per LangGraph node.
- Context utilization ratio.
- Retry token overhead.
- Tokens per successfully completed investigation.
- Token budget violation rate.

## 7. Cost Evaluation and Budget Management

Implement centralized LLM cost tracking.

Maintain a versioned pricing registry containing:

- Provider.
- Model identifier.
- Input token price.
- Output token price.
- Cached token price where applicable.
- Embedding price.
- Reasoning token pricing where applicable.
- Tool or request-based fees.
- Currency.
- Pricing effective date.

Calculate estimated cost before execution and reconcile it with reported usage after execution.

Include:

- LLM inference cost.
- Embedding cost.
- Reranking cost where applicable.
- Evaluation model cost.
- Moderation model cost where applicable.
- Retry cost.
- External tool cost.

Track costs by:

- Request.
- Investigation.
- Agent.
- LangGraph node.
- Model.
- Provider.
- User.
- Tenant.
- Day.
- Month.

Implement atomic budget reservation and reconciliation using Redis or transactional database operations to prevent concurrent requests from exceeding shared budgets.

Support:

- Per-request cost limits.
- Per-investigation cost limits.
- Daily user budgets.
- Monthly tenant budgets.
- Budget warning thresholds.
- Hard spending limits.
- Model fallback policies.
- Cost-aware model routing.

Do not silently bypass safety controls when a budget is exhausted.

For self-hosted models, track estimated infrastructure cost separately from API inference cost.

Do not report local inference as completely free.

### Cost evaluation metrics

- Cost per request.
- Cost per investigation.
- Cost per agent.
- Cost per successful investigation.
- Daily expenditure.
- Monthly expenditure.
- Retry cost overhead.
- Guardrail cost overhead.
- Evaluation cost overhead.
- Estimated versus actual cost deviation.

## 8. LLM Observability

Integrate Langfuse or an equivalent privacy-compatible LLM observability platform.

Create hierarchical traces:

Investigation
  - Input guardrails
  - LangGraph supervisor
  - Log analysis
  - Threat intelligence retrieval
    - Embedding
    - Vector search
    - Sparse search
    - Reranking
  - Evidence correlation
  - Risk assessment
  - Evidence verification
  - Report generation
  - Output guardrails

Every span should record relevant:

- Trace ID.
- Parent span ID.
- Investigation ID.
- Node name.
- Model identifier.
- Provider.
- Start time.
- Duration.
- Status.
- Token usage.
- Estimated or reported cost.
- Retry count.
- Guardrail decisions.
- Error category.

Disable raw sensitive prompt and response logging by default.

Apply redaction before exporting telemetry.

Restrict observability dashboard access using RBAC.

Avoid placing PII or high-cardinality user identifiers in Prometheus metric labels.

## 9. Unified AI Evaluation Framework

Implement an offline and online evaluation architecture using DeepEval, RAGAS, deterministic metrics and human-reviewed datasets.

Evaluate the following categories:

### Safety evaluation

- PII leakage.
- Secret leakage.
- Jailbreak resistance.
- Prompt injection resistance.
- Toxicity.
- Unauthorized tool execution.
- Cross-tenant information leakage.

### RAG evaluation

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

### Agent evaluation

- Task completion rate.
- Tool selection accuracy.
- Tool argument validity.
- Workflow routing accuracy.
- Evidence verification accuracy.
- Retry frequency.
- Escalation accuracy.
- Investigation success rate.

### Performance evaluation

- P50, P95 and P99 latency.
- Time to first token.
- Throughput.
- Timeout rate.
- Queue waiting time.

### Efficiency evaluation

- Input token usage.
- Output token usage.
- Total token usage.
- Cost per investigation.
- Cost per successful investigation.
- Guardrail overhead.

Do not rely exclusively on LLM-as-a-judge.

Use deterministic assertions, labelled datasets and human-reviewed ground truth wherever possible.

Version evaluation datasets, model configurations, prompts and evaluation results.

Record sample sizes and distinguish measured results from estimates.

## 10. Evaluation Database Schema

Create appropriate PostgreSQL tables for:

- llm_requests
- llm_usage
- model_pricing
- investigation_traces
- guardrail_events
- evaluation_datasets
- evaluation_runs
- evaluation_results
- tenant_budgets
- budget_transactions
- security_policy_versions

Each evaluation result must preserve:

- Evaluation ID.
- Dataset version.
- Model version.
- Prompt version.
- Policy version.
- Metric name.
- Metric value.
- Evaluation timestamp.
- Sample count.
- Pass or fail status.
- Failure reason.

Never store raw PII or secrets in evaluation records.

## 11. AI Evaluation Dashboard

Extend the React SOC dashboard with a dedicated AI Operations and Evaluation section.

Include:

- PII detection statistics.
- PII leakage rate.
- Secret detection statistics.
- Jailbreak detection statistics.
- Prompt injection detection statistics.
- Toxicity scores.
- Guardrail rejection rate.
- False-positive and false-negative rates.
- P50, P95 and P99 latency.
- Time to first token.
- Token consumption by agent.
- Token consumption by model.
- Cost per investigation.
- Daily and monthly spending.
- Tenant budget utilization.
- RAG evaluation metrics.
- Agent success rates.
- Trace visualization.
- Model comparison.
- Historical evaluation trends.

Support filtering by date range, model, tenant, investigation type and evaluation dataset.

Use authorized aggregate data and prevent cross-tenant metric exposure.

## 12. CI/CD Evaluation Gates

Integrate evaluation and security regression tests into GitHub Actions.

Fail the release when:

- Critical authorization tests fail.
- Cross-tenant data leakage is detected.
- Unauthorized tool execution occurs.
- Synthetic secrets are exposed.
- Required guardrails are bypassed.
- Safety or retrieval metrics regress beyond approved thresholds.
- Performance exceeds approved latency budgets.
- Cost exceeds approved evaluation budgets.

Define thresholds in version-controlled configuration files.

Do not invent benchmark results or claim that arbitrary thresholds have been achieved.

Run lightweight deterministic tests on pull requests and larger evaluation suites on scheduled or explicitly authorized runs.

## 13. Required Module Structure

Extend the application with:

app/
  llm_gateway/
    gateway.py
    providers.py
    model_router.py
    token_counter.py
    cost_tracker.py
    budget_manager.py

  guardrails/
    pipeline.py
    pii_detector.py
    pii_anonymizer.py
    secret_detector.py
    jailbreak_detector.py
    injection_detector.py
    toxicity_detector.py
    input_guard.py
    output_guard.py
    policy_engine.py

  evaluation/
    runner.py
    datasets.py
    safety_metrics.py
    rag_metrics.py
    agent_metrics.py
    latency_metrics.py
    token_metrics.py
    cost_metrics.py

  observability/
    tracing.py
    metrics.py
    langfuse_client.py
    audit.py

tests/
  security/
  guardrails/
  evaluation/
  performance/

## 14. Mandatory Implementation Requirements

Integrate these components into the existing development phases.

Implement guardrails and gateway interfaces during the secure foundation phase.

Integrate retrieval-level data protection during the RAG phase.

Integrate gateway enforcement and node-level tracing during the LangGraph phase.

Implement evaluation dashboards, benchmark suites and release gates during production engineering.

Security controls must operate at runtime. Evaluation metrics must be calculated from actual observations.

Do not implement fake dashboard statistics.

Do not treat a successful classifier response as proof that an input is safe.

If a mandatory guardrail is unavailable, fail securely or route the investigation to an authorized human reviewer.

Continue autonomous implementation until these requirements are implemented and tested, or document genuine blockers and incomplete functionality.
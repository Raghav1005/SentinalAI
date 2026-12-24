# SentinelAI implementation progress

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

# Phase 2 synthetic acceptance — 25 December 2026

Scope approved by the owner is synthetic fixtures with live imports disabled.
The verification commands are in README. No real organization documents,
cloud inference or production deployment were used.

## Results

| Check | Evidence |
| --- | --- |
| Full pytest | 233 passed, 13 subtests passed, zero failed or skipped, 28.76 seconds, exit 0 |
| Dependencies | 76/76 PyPI release checks and downloaded wheel hashes passed. pip check passed. 7,146 installed file hashes matched. |
| Foundation | Real Keycloak, TLS PostgreSQL, HTTPS FastAPI, grant checks, revocation, logout, session replay denial, audit writer outage and recovery passed |
| Gateway budget | Disposable PostgreSQL reservations, ledger, caps, masking and simulated generation passed |
| Legacy ingestion | Staging, independent review, quarantine, row isolation, withdrawal ordering and cleanup passed |
| New ingestion | Seven approved synthetic sources, four encrypted rejection files, permission checks, version cutover, revocation and stale point cleanup passed |
| Qdrant | TLS and read-only key enforcement passed. Scout found no vulnerable packages among 20 indexed in the minimal runtime. |
| Search | Same-tenant unassigned analyst, foreign tenant, stale grant, wrong platform/category, forged citation and withdrawn IDs rejected |
| Answer | Mock generation through real SQL budget controls accepted verbatim evidence and rejected a fabricated claim |
| Browser | TestClient with simulated identity and retrieval checked default-off route, session, assignment changes, CSRF and forbidden tenant overrides |
| Candidate safety | Separate Windows AMSI and cached classifiers passed synthetic NVD. Default KEV quarantined, exit 1. Field-context experiment reached pending review. Comparison exited 1 because baseline failures remain. |

The tested Qdrant runtime was
`sha256:0d803872305564d0ca32ab33b46b18bfb2b15d1573ee118f35c70c834c19a4f0`.
Scout had reported 65 findings in the unused stock distribution including
two critical and three high. The derivative excludes its Debian runtime
and dashboard. Static Rust component coverage is unverified. Rescan rebuilds.
The Windows pyreadline3 cleanup warning appeared after the passing pytest
summary. The identity readiness failure during the writer outage is intentional.

## Retrieval comparison

The synthetic-rag-v1 fixture has one document for each of seven sources.
The six answerable queries have seven expected source matches. One withdrawn
identifier should abstain. Two answerable queries and the abstention use the
same exact lookup in all modes. Relevance is binary by source because each
source has exactly one fixture record. The runner reports k of 1, 3 and 5.
Precision divides by k even when fewer results exist. MRR uses the first
relevant rank and nDCG uses binary relevance with log base 2 discount.
Queries with no expected answer are excluded from those means. Latency
is the median of seven local searches including SQL authorization and
guardrail rules, excluding model load, indexing and answer generation.

| Final run | Recall@3 | Precision@3 | MRR@3 | nDCG@3 | Abstentions | Median ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Dense | 1.000 | 0.389 | 1.000 | 1.000 | 1/1 | 253.72 |
| Lexical | 1.000 | 0.389 | 1.000 | 1.000 | 1/1 | 244.93 |
| Hybrid RRF | 1.000 | 0.389 | 1.000 | 1.000 | 1/1 | 330.72 |
| Hybrid with cross-encoder | 1.000 | 0.389 | 1.000 | 1.000 | 1/1 | 328.11 |

An earlier run had lexical MRR@3 of 0.917. Equal scores can order differently
with fresh synthetic UUIDs. Initial dense recall@3 was 0.667 because source
IDs were absent from some passages. Exact metadata lookup fixed that issue.
These are development observations on the same fixtures used to tune the
implementation. They do not establish a ranking winner, a latency target,
model safety or factual accuracy on independent data.

## Remaining gates

Keep the unqualified classifier candidates out of live ingestion. The real
scanner probe does not verify malware detection efficacy. The integration
runner uses simulated document scanner and safety callbacks. Real-feed
compatibility, private scanner configuration, production storage and key
lifecycle, durable scheduling, broad human-reviewed benchmarks, operational
scaling and external model integration remain unverified. No live imports
or production incident workflow was enabled.

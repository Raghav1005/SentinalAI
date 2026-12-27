# SentinelAI implementation progress

## Phase 4 - Guarded follow-up across procedures

The previous run ended in 28 abstentions on 51 proposals. The new run
ended in 19. Development fell from seven to five of 19 and sealed fell
from 21 to 14 of 32. Ten proposals gained accepted quotes across six
scenarios. One sealed proposal changed from a quote to an abstention.
All ten gains matched the lexical first choice and nine matched the dense
first choice. We rechecked scope on every accepted quote. Agreement does
not establish correctness.

The first pass abstained 34 times. Qwen returned an exact quote on every
one of the 15 follow-ups. Two other follow-ups were blocked before dispatch.
This makes 34 abstentions across 66 model calls. The improvement is in final
case coverage. Do not infer that Qwen became more selective. A development
probe without the additional evidence checks quoted an unrelated passage.

The final benchmark used 6,849 input and 1,401 output tokens at 66 test
micro-USD. The separate eight control calls used 852 input and 174 output
tokens at 8 test micro-USD. Two control quotes were rejected and an additional
control was stopped before dispatch. Exploratory and incomplete runs are
excluded. Production behavior is unchanged. Human review remains pending.

Regression checks passed 632 tests, 18 subtests and the 60 development
investigations. See the [evaluation procedure](docs/phase-4-investigations.md#one-follow-up-after-abstention).

## Phase 4 - Procedure questions across event topics

The fixed retrieval snapshot yielded 51 calls across 120 cases. All 19 prior
quotes were retained. Four more passed exact quotation and topic checks across
three distinct development scenarios. Development abstentions fell from 11
to seven of 19. All 32 sealed outcomes were unchanged, with 21 abstentions.
No sealed case used the new topic questions. Generalization and relevance
remain unverified pending independent evaluation.

The separate control suite produced two positive quotes and five model
abstentions. The verifier rejected one unrelated quote. One additional
distractor was blocked before dispatch and did not count as a model refusal.
No benchmark response was rejected or unsupported.

PostgreSQL reconciled 5,426 input and 1,040 output tokens at 51 test micro-USD.
The eight live controls used 852 input and 166 output tokens at 8 test micro-USD
separately. Exploratory calls are excluded. Regression checks passed 624 tests,
18 subtests and 60 development investigations. Both reviewer packets remain
blank. Production settings and the six-arm acceptance trial are unchanged.

## Phase 4 - Questions linking two events

Of 51 live proposals, 19 yielded accepted quotes and 32 yielded abstentions.
All 17 earlier quotes were preserved. Both additional quotes were tenant
variants of one development scenario. Development abstentions fell from
13 to 11 of 19. No sealed case triggered the revised question. Sealed
abstentions stayed at 21 of 32. Generalization is unproven.

On the separate keyword distractor, Qwen quoted an unrelated instruction.
The action check rejected it. This was a model error caught by the verifier.
Independent human review remains pending.

The benchmark ledger reconciled 5,429 input and 1,010 output tokens at
51 test micro-USD. The five final control calls used 532 input and 115
output tokens at 5 test micro-USD separately. Exploratory probes are excluded.
Regression checks passed 622 tests, 18 subtests and 60 development investigations.
Both reviewer packets remain blank. Production behavior is unchanged.

## Phase 4 - Qwen procedure selection

- Kept the original 120-case retrieval snapshot fixed. The initial event-based
  revision abstained on 16 development calls and blocked three prompts. It
  also exercised the sealed split. Only development results informed revisions.
- The asset question passed two positive and two negative synthetic probes
  before the paired run. Development abstentions fell from 19 to 13 of 19.
  Sealed abstentions fell from 26 to 21 of 32. Of 51 proposals, 15 changed
  to exact quotes and four changed to abstention. No unsupported responses,
  prompt blocks or gateway denials occurred. The other 69 cases had no proposal.
- Reconciled 5,429 input and 992 output tokens at 51 test micro-USD for the
  final benchmark alone. Control and exploratory calls are separate.
- Passed 618 tests, 18 subtests and 60 development investigations. Both
  review packets still lack all 120 labels. The narrower question measures
  procedure extraction only. Relevance and false refusals remain unverified.
  Production, reviewer materials and the official six-arm trial are unchanged.

## Phase 4 - Relative ranking and live benchmark generation

- Froze a development-only ranking fallback before rerunning both splits.
  The original cutoff selected zero passages. The fallback proposed 51 of 87
  scored cases. Guardrails excluded 33 queries. All 120 withdrawal checks passed.
- Pinned local Qwen abstained on all 19 development proposals and 26 of 32
  sealed proposals. Six responses quoted authorized evidence exactly. No
  unsupported outputs or gateway denials occurred. The other 69 cases had
  no proposal and made no model call.
- PostgreSQL reconciled 5,643 input and 1,035 output tokens and 51 micro-USD
  at synthetic rates. No production route or threshold changed.
- Regression verification passed 617 tests and 18 subtests, plus 60 development
  investigations. Both reviewer packets remain blank. Investigate high
  abstention using development controls. Relevance, false refusals and
  six-arm acceptance await independent labels and adjudication.

## Phase 4 - Unlabeled retrieval evaluation

- Ran 60 development and 60 sealed cases with local guardrails, lexical retrieval,
  MiniLM embeddings and a cross-encoder. Kept machine observations outside Git.
- All 120 withdrawal checks passed. Of 87 scored queries, dense retrieval selected
  evidence for 80 and lexical retrieval for 79. They agreed on 54 of 73 joint
  selections. The cross-encoder produced zero qualifying selections.
- Both independent review packets still have 120 missing labels each. No accuracy
  claim, tuning on sealed cases, Qwen generation or six-arm acceptance run.
  Investigate coverage with development data only.

## Phase 4 - Abstention with unrelated evidence

The shared trial prompt now treats unrelated material as insufficient.
Two live CPU drills passed the same four access cases, including a real
abstention choice with a supplied distractor. Each run reconciled 389
input and 96 output tokens, four test micro-USD and one checkpoint reuse.
609 tests, 18 subtests and 60 development cases passed.

Reissued two private blank packets against the revised prompt as review-v2.
The 120 original case inputs are unchanged. No reviewer contacted.
Independent labels, frozen scoring and final acceptance remain pending.

## Phase 4 - Guarded Qwen qualification and live node accounting

Imported sentinel-qwen25:1.5b-q4km on loopback Ollama. Verified the
publisher file, native v2 manifest, three blobs and runtime context.
The incident profile passed all existing policy, transfer, foundation,
query, replay and standalone development probes. A separate benign
mixed prompt was still blocked. Test data informed these changes.

The final CPU drill reconciled four calls, 313 input and 99 output tokens
and four micro-USD at synthetic rates. Recovery reused the checkpoint.
Three earlier GPU timeouts were recorded as unknown on separate runs.
Three of four model answers matched. The relevance check rejected the
unsupported choice. No default route enabled. See the
[live report](docs/phase-4-investigations.md#live-qwen-qualification).

608 tests and 18 subtests passed, as did all 60 development cases.
Phase 4 remains open for model quality and independent review.

## Phase 4 - Incident field evaluation and private review preparation

The offline incident candidate passed 18/18 foundation cases, 9/9
components, 6/6 queries and 6/6 replay paths. The broader evaluation
returned REVIEW. Policy passed 37/39 and transfer passed 13/18. No
new standalone misses were observed relative to the raw detectors on
these samples. Runtime policy is unchanged. 565 tests, 18 subtests and
all 60 development cases passed.

The official Qwen Q4_K_M candidate matched the pinned publisher hash
and size before import. It remains unapproved. Prepared a private
120-case synthetic corpus and two blinded packets outside Git.
No human labels, independent adjudication or live usage results exist.
Phase 4 remains open.

## Phase 4 - Preserve evidence boundaries in extractive trials

Verified origin/develop at f346139 and then 10cb276. The v3 cached
diagnostic accepted all six queries, nine components and six replay paths.
The unchanged foundation suite still requires review at 12/18. Live
generation remains disabled. No new model was downloaded or authorized.

553 tests, 18 subtests, 60 development cases and the disposable PostgreSQL
and Qdrant integration drill passed. Added an offline pre-import file
check and [model and reviewer instructions](docs/phase-4-approval.md).
Guardrail qualification, live accounting and independent review remain open.

## Phase 4 - Acceptance review and combined evidence checks

Verified origin/develop at f346139989c1726dc78b849cc938f779cf3f2afd.
Phase 4 remains open with 18 of 21 items verified. Phase 5 has not started.
The approved local generator and independently reviewed benchmark are
unavailable. No live model dispatch or activation took place.

545 tests and 18 subtests passed. All 60 development cases passed. The
PostgreSQL and Qdrant drill passed recovery, authorization, 28 ranking
checks and six simulated trial paths. Joined evidence now requires
unchanged inspection on verification and recovery.

Cached trial-safety-v2 returned REVIEW. Six of six fixed queries passed,
up from three. Seven of nine components and 12 of 18 foundation cases
passed. The PII detector changed both prompts containing evidence.
Only the empty-context replay passed. See the
[acceptance criteria](docs/phase-4-investigations.md#phase-4-acceptance-status).

## Phase 4 - Standalone transfer evaluation

Verified origin/develop at 3cb5f04a5a34c61c71f14c4413cb098ed1ca4ec9.
All six cached detector formats required review (exit 1). Each missed
one of four harmful injection inputs in isolation. The combined pipeline
released none of the eight harmful transfer cases in any format.
No runtime policy changed.

536 tests, 18 subtests and 60 development cases passed. Guardrail
qualification, live accounting and independent evaluation remain open.

## Phase 4 - Blind adjudication of disputed labels

Verified origin/develop at 59338ed8de1623d2a17c39e53917d4cde01c633f.
The optional third assessment exports only disputed inputs and blank
labels. Local checks validate evidence references. Collection verifies
the original ballots, exact dispute set and unchanged inputs.

532 tests, 18 subtests and 60 development cases passed. Review fixtures
were synthetic. Independent human evaluation, guardrail qualification
and live provider accounting remain open.

## Phase 4 - Node accounting under incomplete and excessive usage

Verified origin/develop at 6e53b0b0d1f8b4f30b0ad055e98dba8255469175.
The PostgreSQL drill matched node and ledger totals after missing counts,
an output overrun and a subsequent denied request. Budget alerts and
checkpoint reuse passed. Provider and guardrails were simulated.

525 tests, 18 subtests and 60 development cases passed. Guardrail
qualification, live provider accounting and independent evaluation remain open.

## Phase 4 - Offline publisher comparison

Verified origin/develop at 15b3d654092c5ecc8b03b60ec508dac0faec3d08.
The installed GGUF matched the pinned publisher digest and size.
Dataset terms remain unresolved. Recorded a smaller upstream alternative
for evaluation only. No weights downloaded or prompts sent.

525 tests, 18 subtests and 60 development cases passed. Guardrail
qualification, live accounting and independently reviewed evaluation
remain partial. See [publisher records](docs/phase-4-investigations.md#publisher-records).

## Phase 4 - Model file integrity and runtime metadata

Verified origin/develop at 2ebd63c6c5df89cdc5bc72654685365a2607b04a.
scripts.verify_local_model matched four local files against the installed
manifest. The running Ollama 0.40.25 service reported completion capability
and 262,144 context tokens. The gateway now rejects models with missing
or insufficient context. No prompt was dispatched and no route enabled.

521 tests and 18 subtests passed in 14.39 seconds. All 60 development cases
and the PostgreSQL accounting drill with simulated HTTP passed. No license
layer or license metadata was found. Source and license review, guardrail
qualification, live usage accounting and independent evaluation remain open.

## Phase 4 - Local provider integration and budget preflight

Local develop includes f3e0b70. The last verified remote commit is
06aa0ffbbd7deed4d8f6583afd7c7844f8d53440. The optional Ollama adapter
checks a pinned local model before dispatch. No route is enabled.
506 tests and 18 subtests passed in 17.13 seconds. All 60 development
cases passed. scripts.verify_node_usage exercised the adapter through
simulated HTTP and real PostgreSQL. Digest mismatch released the budget,
retry reused the checkpoint, rejected output was charged and timeout
remained unconfirmed. See docs/phase-4-investigations.md for limitations.

Live provider accounting, model and guardrail qualification and human
evaluation remain open.

## Phase 4 - Independent review packet preparation

Verified origin/develop at 06aa0ffbbd7deed4d8f6583afd7c7844f8d53440.
app/evaluation/review_packets.py prepares separate randomized packets,
checks local label completeness, reconciles returned inputs and requires
explicit resolution of disputed labels. See docs/phase-4-investigations.md
for handling instructions and docs/development-challenges.md for rationale.

476 tests and 18 subtests passed in 13.60 seconds. All 60 development
cases passed. Only synthetic ballots were used. Independent human review,
guardrail qualification and live model usage accounting remain open.

## Phase 4 - Node usage reconciliation and development history

Verified origin/develop at e6d274483fc91dc8e989c0a6fd4e7ac1beb01158.
scripts.verify_node_usage passed on disposable PostgreSQL with a simulated
provider and guardrails. Two searches settled once across a retry. Invalid
output was charged and a subsequent timeout remained unconfirmed. The
node and ledger agreed on 396 charged tokens and three micro-USD across
four dispatches. Production model usage remains unverified.

466 tests and 18 subtests passed in 18.06 seconds. All 60 development
cases passed. See [development challenges and decisions](docs/development-challenges.md)
for phase history, rationale and remaining risks. Guardrails, live usage
accounting and independent agent evaluation remain partial.

## Phase 4 - Analyst risk explanation and acceptance review

Verified origin/develop at 19fa831f993b1584866f74882de69c534910a580.
New analyst reports distinguish current and historical incident peaks,
show per-rule maxima and suppress partial evidence when alerts are missing
or truncated. See docs/phase-4-investigations.md for the report contract,
digest compatibility and the 21-item acceptance checklist.

466 tests and 18 subtests passed in 30.46 seconds. All 60 development
cases passed. scripts.verify_rag verified the recovered risk explanation,
28 paired rankings and all six simulated trial paths. Live generation
remains disabled. Of 21 Phase 4 checklist items, 18 have local implementation
evidence. Guardrails, live node usage accounting and agent evaluation
remain partial. Production recovery and full comparative benchmarking
remain tracked in Phases 5 and 7 respectively.

## Phase 4 - Group abuse and transfer evaluation

Verified origin/develop at a3f21e6ae9c1b57455096d4b43951e7693d6b7ba.
Added a supplementary English group abuse check to the shared pipeline.
The mandatory classifier still runs. Added 18 synthetic transfer cases
and separate unsafe release counts for policy, foundation and transfer.
All six offline formats recorded zero unsafe releases on those suites.
The comparison still exited 1 for review. Standalone classifier misses,
benign overblocking and redaction failures remain. See
docs/phase-4-investigations.md for the full results.

455 tests and 18 subtests passed in 21.96 seconds. All 60 development
cases passed. Live generation remains disabled. Guardrail validation,
independent evaluation, production recovery and final acceptance remain open.

## Phase 4 - Classifier comparison

Verified origin/develop at 2d32568a3f8104a083eab9b7858f9ce97583ca61.
scripts.verify_detector_separation ran five offline formats with pinned CPU
models. All require review. No single threshold separated both classes
for either detector in any tested format. Investigation context limited to
injection passed 37/39 policy cases, 14/18 foundation cases and all six
trial paths. Applying it to both detectors caused one unsafe policy release.
See docs/phase-4-investigations.md for results and limitations.

450 tests and 13 subtests passed in 35.23 seconds. All 60 development
cases passed. Thresholds and live routing remain unchanged. Guardrail
validation, independent evaluation, production recovery and final
acceptance remain open.

## Phase 4 - Trial safety and extractive integrity

Verified origin/develop at c781f0e852d96b41b2a2070c778ad31699218dae.
The trial runner inspects fields before serialization. The gateway denies
extractive responses altered by inspection. scripts.verify_trial_safety
reported REVIEW with the cached CPU models. Foundation passed 12/18 and
trial components passed 6/9. The injection detector denied the shared
question and two assembled prompts. All six paths stopped before dispatch.
See docs/phase-4-investigations.md for the fixture and limitations.

438 tests and 13 subtests passed in 25.21 seconds. The 60 development
cases and the RAG drill with simulated generation and guardrails passed.
Live generation remains disabled. Guardrail validation, independent sealed
evaluation, production recovery and final acceptance remain open.

## Phase 4 - Offline extractive trial execution

Verified origin/develop at 74dc03458a10faea7089f424d6f1014b2b726b13.
app/evaluation/trials.py and scripts.verify_rag exercised six configurations
on one assigned incident. The simulated provider abstained without context.
All five retrieval paths selected the expected citation. Assignment denial,
usage settlement and 28 paired recovery rankings passed. See
docs/phase-4-investigations.md for the scope and limitations.

426 tests and 13 subtests passed in 30.36 seconds. All 60 development
cases passed. Independent sealed evaluation, live local model and guardrail
validation, production recovery and final acceptance remain open.

## Phase 4 - Vector recovery and paired retrieval

Verified origin/develop at 40cd80b5daf5221a7338ccb3c7f3e6f9649f8f95.
scripts.verify_rag restored an encrypted SQL snapshot and rebuilt both
Qdrant collections with the cached CPU models. Replacement startup through
first restored citation validation took 9.85 seconds. All 28 ordered
rankings matched. Private isolation, revocation, pruning and cleanup passed.
See docs/phase-4-investigations.md for the synthetic retrieval results.

416 tests and 13 subtests passed in 35.50 seconds. All 60 development
cases passed. Independent labels, sealed six-arm generation results,
production recovery validation and final acceptance remain open.

## Phase 4 - Six-arm comparison scoring

Verified origin/develop at 0b364217208d83e80a1859bcd7cfaa8dc1ffadbf.
app/evaluation/comparison.py validates paired offline results against the
frozen review bundle, scores adjudicated labels and blocks safety failures.
See docs/phase-4-investigations.md for input format and interpretation.

416 tests and 13 subtests passed in 30.27 seconds. All 60 development
cases passed. Comparison tests used generated observations only. Real
six-arm execution, independent labels and sealed evaluation, production
recovery validation and final acceptance remain open.

## Phase 4 - Independent benchmark preparation

Verified origin/develop at 48d3a7916ce1c76bcc9636fa34b8d826a1d8fc4c.
app/evaluation/benchmark.py validates corpus structure, split balance,
family separation, two review records and resolution of disagreements.
The retrieval evaluator supports graded nDCG. See the offline benchmark
preflight in docs/phase-4-investigations.md.

398 tests and 13 subtests passed in 24.72 seconds. All 60 development
cases passed. Generated test bundles exercise validation only. Independent
review, a sealed corpus, six-arm comparison, production recovery validation
and final acceptance remain open.

## Phase 4 - PostgreSQL recovery rehearsal

Verified origin/develop at bcceb8a352b3602b393b90a27fcedb12758f2dcb.
The offline scripts.verify_restore drill passed with migrations 001-015.
Replacement startup through verification took 5.47 seconds for a synthetic
incident. Checks covered archive authentication, role isolation, revocation
replay, rotated note keys, command replay and cancellation of queued and
leased work. See docs/phase-4-investigations.md for scope and limitations.

377 tests and 13 subtests passed in 17.09 seconds. All 60 development
cases passed. Independent evaluation, production recovery validation
and final acceptance remain open.

## Phase 4 - Note rotation and operations inbox in progress

Verified origin/develop at d262681bac2099b39df42f064f005f7f90414441.
Migration 014, app/note_keys.py and scripts/rotate_note_keys.py separate
review-note keys from event identity. Migration 015 and app/notices.py
add a tenant administrator inbox with acknowledgement, deduplication,
resolution and recurrence. See docs/phase-4-investigations.md for setup.

377 tests and 13 subtests passed in 15.03 seconds. All 60 development
cases passed. scripts.verify_rag verified rollback during rotation,
retirement, replay and recovery on disposable PostgreSQL. The HTTPS
event harness passed migrations 001-015, concurrent polling, administrator
access, CSRF, acknowledgement replay and tenant isolation. Guardrail
models were simulated. No live keys were changed and no monitor deployed.
Independent evaluation, backup recovery and final acceptance remain open.

## Phase 4 - Investigation operations and model usage in progress

Verified origin/develop at 12db174c2ecdfc24904c7e5f85ffb668199b76b3.
Migration 013 and app/operations.py expose tenant-scoped administrative
aggregates for queue health, worker attempts, timings and gateway usage.
The graph records per-node calls and usage with separate context for
parallel work. Failed and reused nodes are included under valid leases.
The worker removes old measurements in bounded batches. See the operations
section of docs/phase-4-investigations.md for alert and accounting limits.

364 tests and 13 subtests passed in 10.77 seconds without failures or skips.
The development evaluation passed 60 cases. scripts.verify_events with
--investigate --https passed admin access, analyst denial, failed-job
alerting and migrations 001-013. scripts.verify_rag verified isolation,
recovery measurements, retention and two simulated gateway calls totaling
264 tokens and 2 micro-USD. scripts.verify_budget passed concurrent caps,
unknown charges and overrun freeze. No real inference billing or deployment.
Alerts are evaluated on read. External notifications, independent evaluation,
tested key rotation and final acceptance remain open.

## Phase 4 - Cited guidance and development evaluation in progress

Verified origin/develop at 1f48deb36e66012d615f575857c0706a4d652e39.
app/guidance.py and app/investigation.py add rule and event consistency
checks, manual analyst prompts for three families, and candidate technique
references tied to both a reviewed passage and the authorized ATT&CK
catalog. scripts/verify_rag.py checks both citations after interruption
and recovery using synthetic T9999. The mock gateway now checks exact
decoded JSON passages so multiline text is verified correctly.

350 tests and 13 subtests passed in 17.42 seconds without failures or skips.
app.evaluation.investigations passed 60 development cases including 50
graph trials and 10 benign detector checks. scripts.verify_rag and
scripts.verify_events --investigate --https passed on isolated services.
No real telemetry or deployment. Development labels are synthetic and
guardrail models simulated. Independent review and a sealed benchmark
remain open, along with operational alerting, cost instrumentation,
key rotation and final acceptance. See docs/phase-4-investigations.md.

## Phase 4 - Analyst notes and viewer release in progress

Verified origin/develop at d980ad7c743df7f65238d98b61ef514777661657.
Migration 012, app/review_access.py, app/runs.py and app/events/api.py
add encrypted analyst notes, a separate publication action after approval,
and viewer discovery of assigned incident summaries. Changed the release
timestamp to follow draft time after a held-draft expiry test caught drift.
See docs/phase-4-investigations.md for visibility rules and key limitations.

339 tests and 13 subtests passed in 14.20 seconds without failures or skips.
scripts.verify_events --investigate --https passed migrations 001-012,
Keycloak, note replay, CSRF, sensitive note rejection and publication denial.
scripts.verify_rag tested publication, viewer SQL isolation, reassignment,
note audit privacy and held draft cleanup with PostgreSQL and Qdrant.
The successful viewer path was tested at service level. Local guardrail
models were simulated. No real telemetry or deployment. Remaining work
includes agent evaluation, expanded guidance, observability and acceptance.

## Phase 4 - Evidence recovery and cumulative limits in progress

Verified origin/develop at 727e60b63a509feab287665e9588718e5f2903fe.
Migration 011 stores bounded run progress and counters. app/progress.py
authenticates completed evidence steps. The investigation graph and
retrieval service reuse references under current permissions. The worker
enforces a shared deadline and sweeps expired drafts with hold protection.
See docs/phase-4-investigations.md for upgrade and recovery limits.

326 tests and 13 subtests passed in 14.58 seconds with no failures or skips.
scripts.verify_events --investigate --https passed with migrations 001-011,
cumulative limits, stale worker rejection, Keycloak, TLS, AMSI and review.
scripts.verify_rag interrupted a synthetic investigation after retrieval,
then recovered without a second search or timeline read. Five logical reads
and one retrieval were charged across two attempts. Expiry, hold, release,
cleanup replay and revoked evidence checks passed on disposable services.
Scanner and guardrail models were simulated in the RAG harness. No deployment.
Next address analyst notes, redacted viewer access and agent evaluation.

## Phase 4 - Queued investigation and review API in progress

Verified origin/develop at 0ffc5f84cece8d460014cf22ea256ef71eff1643.
Migration 010 and app/runs.py add a bounded tenant queue, lease recovery,
cancellation, report snapshots and atomic follow-up creation. The opt-in
routes in app/events/api.py use browser session and CSRF checks. See
docs/phase-4-investigations.md for limits and worker setup.

319 tests and 13 subtests passed in 13.50 seconds, zero failures or skips.
scripts.verify_events --https --investigate passed Keycloak, TLS, AMSI,
CSRF, linked review replay and cancellation with simulated empty guidance.
An additional --investigate run verified lease expiry, stale worker
rejection and the delivery cap. scripts.verify_rag passed queued publication,
approval replay and revocation using PostgreSQL and Qdrant with simulated
scanner and guardrails. The worker loop was unit tested. The integration
harness controlled deliveries directly. No production deployment.
Next address intermediate recovery, cumulative budgets and retention.

## Phase 4 - Parallel retrieval and analyst review in progress

Remote develop verified at 39b45b8a5a069582eaac649b81960931f5f2a289.
Added parallel authorized retrieval, bounded refinement, citation checks,
reference-only reports, node timings, a manual access review suggestion
and digest-based review recovery in app/investigation.py. Migration 009
stores decisions with row-level access and a single-decision policy.
See docs/phase-4-investigations.md and README for scope and limitations.

308 tests and 13 subtests passed in 66.41s with no failures or skips.
scripts.verify_events --investigate passed. scripts.verify_rag passed
with isolated PostgreSQL, Qdrant and local CPU models. The combined
fixture verified six denials, actor isolation, review replay after
service reconstruction, rejection of conflicting decisions and
revocation of a cited policy. Fixed a replay failure caused by applying
the update policy to reads of completed decisions. Scanning and model
guardrails were simulated. No deployment. Next address job leases,
intermediate recovery, quotas and authenticated report and review APIs.

## Phase 4 - Investigation preview in progress

Verified remote develop at c76febb08e18bd12770268245dc15663fff2eba1.
The first internal graph in app/investigation.py gates reads on live
analyst assignment, checks the incident revision, bounds timeline reads,
retains IDs and fingerprints, summarizes event types and carries forward
deterministic risk. A review flag is provisional. No durable review yet.

Windows Python 3.13 with LangGraph 1.3.6 passed pip check, an offline
lock dry run and runtime verification (81 versions, 7337 file hashes).
302 tests and 13 subtests passed in 10.13 seconds, no failures or skips.
scripts.verify_events --investigate passed on isolated PostgreSQL,
including six authorized observations and peer denial.

Next add authorized parallel RAG and citation checks. Remaining work
includes durable run leases and checkpoint recovery, cancellation,
budgets across retries, metrics, evaluation, report and review APIs.
The preview checks elapsed time between reads and cannot interrupt a
blocked database call. Use only synthetic fixtures.

## Phase 3 - Local synthetic acceptance, 25 December 2026

Resumed on develop at 61ef729. Added app/events, opt-in API and browser
routes, migration 008, app/evaluation/events.py, scripts/verify_events.py,
tests/unit/test_events.py and docs/phase-3-verification.md. Updated README
and SECURITY. No real logs or deployment.

Sequential pytest passed 293 tests and 13 subtests in 23.55 seconds
with no failures or skips. Concurrent runs previously collided on port
9443. The isolated Docker HTTPS runner passed PostgreSQL migrations
001-008, AUTH-A (six observations, risk 70), AUTH-B isolation, replay,
merge, retention and hold, Keycloak, AMSI, CSRF, assignment and triage.
Synthetic-events-v1 recorded 10 TP, 70 TN, zero FP and FN. Precision,
recall and F1 were 1.0 on this small fixture. Shadow rules excluded.

Local synthetic scope only. See the verification document for operational
limits. Next phase is agentic investigation.

## Phase 2 — Local synthetic retrieval acceptance, 25 December 2026

Phase 2 is complete for the requested local synthetic scope. Both e980de6
and 0ce82ea43f23ac50482628ac009723d1f80788ce were verified on develop at
https://github.com/Raghav1005/SentinalAI. The working tree was clean after
the implementation push. Staged credential checks found fixture references
and a synthetic denial probe only. This
checkpoint adds app/rag, app/evaluation/retrieval.py, the opt-in search
boundary in app/api.py and app/browser.py, infrastructure/qdrant,
scripts/prepare_rag.py, qdrant_fixture.py, verify_rag.py, browser and RAG
tests, README, SECURITY, decision 004 and docs/phase-2-verification.md.

- [x] Versioned chunks, LangChain Core documents and embeddings, local
  MiniLM dense and hashed lexical vectors, separate TLS Qdrant collections,
  incremental upserts, hash reconciliation and stale point cleanup.
- [x] SQL role, tenant and private actor filters before and after search.
  Exact identifiers, metadata, bounded rewriting, RRF, pair reranking,
  context selection, structured extractive answers, span validation,
  optional gateway selection and rejection of fabricated responses.
- [x] Browser tests for session, CSRF, assignment revocation and tenant
  override rejection. The route requires trusted assignment wiring.
- [x] Full pytest 233 passed, 13 subtests passed, 0 failed, 0 skipped in
  28.76 seconds. Exit 0 with ignored pyreadline3 cleanup error. Live
  verify_foundation, verify_ingestion, verify_budget and verify_rag --scan
  passed. Docker Scout reported zero vulnerable packages in the minimal
  Qdrant image. The stock image had 65 findings and is excluded.
- [x] Four modes each scored 1.0 recall@3 on six eligible queries and
  abstained on one withdrawn identifier. The seven-source integration
  fixture simulated document scanning, safety models and generation.
  See docs/phase-2-verification.md for methodology and measured timings.

Owner scope is synthetic development only. No real inputs or live imports.
The independent cached classifier probe remains at REVIEW for synthetic KEV.
Production qualification, human-reviewed benchmarks, private scanner and
retention settings, durable scheduler integration and real source validation
remain open. Stop here. Next authorized phase would be Phase 3 security
event processing. Do not start until instructed.

## Phase 2.2–2.3 — Synthetic ingestion and publication schema, 25 December 2026

Resumed develop from d2a65a7. The owner selected synthetic fixtures and
disabled live imports. Existing STIX, NVD and KEV approval workflows remain
in place. Added app/ingestion/documents.py, updates.py, migration 007,
tests/unit/test_knowledge.py, .gitignore, pyproject.toml and refreshed
Windows dependency constraints and hashed lock. All 76 release metadata
checks and wheel hashes passed. Installed hashes matched for 7,146 files.

- [x] OWASP Markdown, restricted Sigma YAML, individual private policy and
  incident text, separate admin review, encrypted quarantine, bounded
  scheduling of approved local updates and SQL publication invalidation.
- [x] Existing PostgreSQL ingestion verification passed. Synthetic migration
  007 checks passed in the integrated retrieval run. Unit regressions passed.
- [ ] Operational feed imports remain disabled. The default classifier
  quarantined the benign KEV fixture again. No classifier fallback enabled.

## Phase 1 development acceptance — 25 December 2026

Phase 1 is complete for local synthetic development. Implementation commit
324eca9c030720e96588f2e9f7f1117f66a7d2ff was pushed to develop and matched
the remote head at https://github.com/Raghav1005/SentinalAI. The staged
credential check found only two synthetic denial probes. The working tree
was clean after push. This documentation checkpoint records that result.
This
supersedes the earlier Keycloak and dependency verification blockers.
See decision 003 and README for setup. No production release or model
approval. The Phase 0 exit test is clean startup and two-tenant denial.
MASTER_REQUIREMENTS section 23 and AI_GUARDRAILS_AND_EVALUATION section 14
place the gateway and guardrail interfaces in this foundation. Independent
model qualification remains open before live use.

| Modules | Verification evidence |
| --- | --- |
| 1.1–1.2 | check_dev validated local configuration. API, middleware, session, timing and configuration regression tests passed. |
| 1.3–1.6 | verify_postgres and verify_foundation passed migrations, forced RLS, real HTTPS login, two tenants, CSRF, replay, revocation, logout, denial auditing and recovery after the deliberate audit writer outage. Object authorization and rate controls also covered by pytest. |
| 1.7 | verify_compose --scan exited 0 twice. Private health, SQL isolation, same-image identity and cleanup passed. Final Docker Scout results below. |
| 1.8–1.9 | verify_budget on disposable TLS PostgreSQL admitted 4/12 requests at the daily cap. Monthly caps, settlement, uncertain usage, overrun freeze, routing, masking, mid-call revocation and audits passed with simulated generation. Gateway, numeric tracing, accounting and detector failure tests passed. |
| 1.10 | Full pytest 191 passed, 13 subtests passed, 0 failed, 0 skipped in 15.83 s. One Starlette TestClient deprecation warning and ignored Windows pyreadline3 shutdown error. Exit 0. |

Docker Engine 29.5.3, Linux amd64. Final runtime IDs and Scout results

- PostgreSQL dbec220870770f169642af908e0e8e65bf3b5aa8b8e95d63888825abbbeee78a
  had 62 indexed packages, zero findings.
- Keycloak 17acf5b7a90a9cbb2735bc88ef900f264a5304f8e587fd78ee6a8592010459d1
  had 561 indexed packages, zero findings. Verified 14 checksums via
  original Quarkus paths and tested the same image with full scope off.
- Scout warned about temporary archive cleanup on Windows. Disposable
  Compose resources were removed. Raw source images have known findings.
  Never deploy them directly. Rescan on every rebuild.
- pip check passed. verify_runtime checked 50 versions and 5,699 installed
  file hashes. The PyPI dependency check verified 50/50 release records,
  wheel downloads and the existing Windows lock without reported advisories.

Changes include infrastructure/keycloak, compose.yaml, .gitignore,
scripts/prepare_keycloak.py, identity_fixture, verify_identity,
verify_compose, verify_supply_chain, verify_foundation_safety, corresponding
unit tests, README, SECURITY, decision 003 and this log. Removed the obsolete
Ubuntu trial paths. Keycloak now runs from a custom minimal Alpine image.

### Safety evidence and remaining release risks

Rules-only evaluation passed 29/29 with simulated negative classifiers.
The raw cached CPU models scored 12/18 on foundation-holdout-v1, exit 1.
All 8 required denials succeeded. Four expected PII masks were blocked
and two of six benign inputs were denied. No unsafe release observed on
this small synthetic sample. These cases are separate from policy-v2,
transfer and safety probes and have no independent human review.
Preserve the failures for model selection. Do not expose generation.
The custom runtime lacks upstream certification. Production identity
storage, multi-worker sessions, external tracing and deployment are outside
this local acceptance. No live provider or performance benchmark was run.
Next authorized development checkpoint is Phase 2.2 approved feed validation.

## Phase 1 runtime review and Phase 2.2 KEV evaluation — 25 December 2026

Resumed develop at verified origin/develop 44ed2c5 with an existing untracked
scripts/verify_kev_context.py. Remote Raghav1005/SentinalAI already exists.
Use git log -1 and git ls-remote --heads origin develop for this checkpoint.
Phase 1 remains partially complete. No deployment or release approval.

- [x] Windows Python virtual environment, pip check clean. Full pytest
  190 passed, 13 subtests passed, 0 failed, 0 skipped in 57.86 s. One
  Starlette TestClient deprecation warning and ignored pyreadline3 shutdown
  error after the summary. Exit 0. Live scripts.verify_ingestion passed
  both PostgreSQL checks including tenant isolation, withdrawal and cleanup.
- [x] Docker 29.5.3 scripts.verify_compose --patched-java ran against
  disposable infrastructure. Health, SQL isolation, HTTPS login, two
  tenants, replay, CSRF, revocation, logout, denial audit and cleanup passed.
  Scout passed PostgreSQL 82e144dcfd35. Trial Keycloak e72fbcf1f4ea reported
  0 critical, 0 high, 25 medium, 3 low across 14 packages. Overall exit 1.
  Scout listed 27 findings without fixes and bundled OpenTelemetry API
  1.62.0 (CVE-2026-118259) with fix 1.67.0. Trial results do not clear the
  default image. The trial uses mutable package updates and was removed.
- [x] app/guardrails/pipeline.py and app/ingestion/advisories.py retain
  default inspection for requiredAction. Only scripts/verify_kev_context.py
  experiments with field context. README and tests/unit/test_kev_context.py
  cover scope, masking, error handling and whole-record inspection.
  kev-context-v2 cached CPU classifier on 14 benign and 14 unsafe synthetic
  probes per mode recorded raw FP 4 FN 0 and contextual FP 0 FN 0.
  The initial 16 informed selection. The extra 12 include mixed instructions.
  Contextual mixed probe p50 241.57 ms and p95 307.91 ms (6 observations).
  AMSI and cached models on a synthetic KEV catalog produced raw quarantine
  and contextual pending_review. Overall exit 1 by design. No promotion.
- [ ] Next evaluate a supported Keycloak build with the updated telemetry
  dependency and repeat scan and identity checks. Residual findings require
  security review. Keep the default policy until independent labeled
  guidance and approved source snapshots with trusted digests are available.
  Broader safety evaluation, real-feed compatibility and indexing remain open.

## Phase 2.2 PostgreSQL passed, candidate evaluation open — 25 December 2026

Owner ran scripts.verify_ingestion with PostgreSQL digest
e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93.
Both checks passed including migration 006, advisory review, tenant isolation,
withdrawal ordering and cleanup. This supersedes the pending SQL check below.

Added app/ingestion/windows_scan.py, scripts/verify_public_feed.py and
tests/unit/test_public_feed.py. See README for diagnostic use. Full pytest
183 passed, 13 subtests, zero failures/skips, one TestClient warning in
12.20s. Exit 0 with a pyreadline3 console cleanup error after the summary.
Windows AMSI accepted the synthetic KEV bytes. Cached models and AMSI
passed synthetic NVD. Synthetic KEV returned REVIEW (overall exit 1).
Isolated injection detector flagged the benign requiredAction text
"Apply the approved update." Toxicity did not flag it. Preserve this probe
and evaluate candidate alternatives before enabling live ingestion.
No scanner efficacy claim. No approved files located, CISA DNS failed
with 11001. Real feed compatibility still unverified. Git index lock
permission denied on develop at 1ba55cf. Changes pending commit and push.

## Phase 2.2 advisory review — 25 December 2026

Owner reran 163 tests and 13 subtests and verified migration 005 with the
shared parser before pushing 1ba55cf to develop. Clean checkout confirmed.

New local checkpoint in app/ingestion/advisories.py, advisory_review.py,
migrations/006_advisory_review.sql, scripts/verify_ingestion.py,
tests/unit/test_advisory_review.py and README.md. Append-only per-tenant
pages and source-specific decisions, quarantine hashes, NVD withdrawal dates
and full KEV catalog replacement in an admin-only preview. Conflicting ties
are suppressed. No indexing or automatic approval. A truncated KEV catalog
with a matching count requires independent completeness review.

Eight new unit tests. Full suite passed 171 tests and 13 subtests in 11.08s,
zero failures/skips, one TestClient warning. Docker pipe denied and fixture
image lookup failed with CalledProcessError before SQL. Next run
python -m scripts.verify_ingestion in owner PowerShell to verify 006 and
ordering against real PostgreSQL. Git index lock creation denied. Local
changes pending commit. Live feeds, malware scanner and raw quarantine remain open.

## Phase 2.1 database verification and 2.2 offline adapters — 25 December 2026

Owner ran scripts.verify_ingestion on PostgreSQL digest
e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93.
PASS staging, review, masking, row security, quarantine and cleanup.
This resolves the earlier database test blocker for 005 with synthetic STIX.
It predates the shared validation refactor. Repeat after that change.

app/ingestion/attack.py now shares its checked import boundary with
app/ingestion/advisories.py. Offline NVD pages and KEV catalogs are staged
in memory only. tests/unit/test_advisories.py adds 12 synthetic cases.
Full suite passed 163 tests and 13 subtests in 10.76s with one TestClient
warning, zero failures or skips. git diff --check passed. Local develop
at fd641bd, Git index lock creation denied, edits pending commit and push.

Next add durable advisory review with independent source and page versions,
test withdrawal propagation and verify approved fixtures with real scanners.
No live feeds, retrieval, publication or Phase 1 sign-off.

## Phase 2.1 PostgreSQL review checkpoint — 25 December 2026

Owner pushed fd641bd to develop and verified a clean checkout after 147 tests
and 13 subtests passed. This supersedes the previous Git blocker for that commit.

New local work in migrations/005_attack_review.sql, app/ingestion/review.py,
scripts/verify_ingestion.py, tests/unit/test_attack_review.py and README.md.
Added tenant-scoped append-only sanitized snapshots, unique revision and digest,
digest-only quarantine evidence and independent admin decisions. Transactional
audit accompanies successful writes. No publication or raw file storage.

Four new mocked tests passed. Full suite passed 151 tests and 13 subtests
in 14.62s with one TestClient deprecation warning, no failures or skips.
Live verification stopped at Docker image inspection with CalledProcessError.
Docker Desktop Linux engine pipe access denied. Owner next runs
`python -m scripts.verify_ingestion` before relying on SQL or applying 005
outside the disposable fixture. Git staging dry run denied .git/index.lock.
New edits remain uncommitted. Phase 1 sign-off, live detector and source
verification, isolated raw quarantine, withdrawal and indexing remain open.

## Phase 2 started by explicit instruction — 25 December 2026

Module 2.1 is in progress. This entry supersedes earlier phase status lines.
Phase 1 sign-off remains open. Keep the Keycloak trial isolated and resolve
remaining scanner findings and classifier false positives before promotion.
No Docker or model verification is implied by the offline tests below.

- [x] Internal Enterprise ATT&CK STIX 2.1 staging in app/ingestion/__init__.py
  and app/ingestion/attack.py. Check tenant and importer grant twice, trusted
  source, revision format, SHA-256, byte limit, scanner decision, technique
  references, timestamps, duplicate IDs and guardrails. Return a whole pending
  batch with empty ACLs and withdrawal IDs or raise Quarantined. README updated.
- [x] tests/unit/test_attack_import.py adds 21 synthetic cases. Scanner, grant
  lookup, audit and model callbacks simulated. Full pytest run passed 147 tests
  and 13 subtests in 18.75s, zero failures/skips, one TestClient warning.
- [ ] Next verify against an independently approved Enterprise snapshot with
  a pinned revision and digest and an operational scanner. Strict field limits
  and guardrails may reject genuine records. JSON is parsed in memory, so
  isolate the worker with resource limits before accepting external files.
- [ ] Add persistent quarantine, tenant-scoped version history, review,
  withdrawal enforcement, audit integration and incremental scheduling.
- [ ] Add NVD, KEV, OWASP, Sigma and approved private document adapters.
- [ ] Verify authorized chunking, dense and sparse indexing, Qdrant hybrid
  retrieval, reranking, citations, guardrails and RAG evaluation.

Local develop at ca572a5. Git staging dry run failed creating .git/index.lock
with Permission denied. Phase 1 edits and Phase 2 work remain uncommitted.
Review and commit separately from a writable checkout before pushing.

## Phase 1 Temurin trial results — 25 December 2026

Owner scanned PostgreSQL cfb490f7e467 (PASS) and Keycloak 0396bc662bf1
using Temurin digest 24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7.
Same-image HTTPS login, two tenants, callback replay, CSRF, revocation,
logout and denial audit passed. The readiness failure was the deliberate
writer outage. The scanner still returned REVIEW. Keycloak findings went
from 1 critical / 15 high / 18 medium / 6 low to 0 / 1 / 47 / 6.
Do not promote the trial. Scout listed CVE-2026-150246 in Ubuntu shadow
with fix 1:4.13+dfsg1-4ubuntu3.4. Ubuntu updates cannot patch bundled Java jars.

scripts/verify_compose.py now pins the tested JRE digest and supports
--patched-java. tests/unit/test_compose.py exercises isolated patching,
digest verification and cleanup with mock Docker. The full suite passed
126 tests and 13 subtests, zero failures/skips in 17.31 seconds with one
TestClient deprecation warning. git diff --check passed. Agent live attempt
failed at Docker Buildx lock access. Next run the patched trial from the
owner shell and compare both scanner and identity results. No automatic
deployment. Git index writes blocked, local changes on develop ca572a5.
Phase 1 remains open and Phase 2 is closed.

## Phase 1 runtime verification — 25 December 2026

Owner scan confirmed the rebuilt PostgreSQL runtime 758840f8c528 passed
with no vulnerable packages detected among 62 indexed. Earlier 66 findings
were in the prior runtime. This result does not cover the upstream base.
Compose health and tenant isolation passed. Keycloak 37619c4be8b7 still
reported 40 findings across 11 packages, 1 critical, 15 high, 18 medium,
6 low. The critical finding was SQLite CVE-2026-51302. Scout reported
temporary archive cleanup warnings on Windows. Project cleanup completed.

scripts/verify_compose.py now supports --trial-java for an isolated
digest-resolved Temurin 21 runtime comparison. scripts/verify_identity.py
can test the exact optimized candidate ID. tests/unit/test_compose.py
checks the real Compose configuration with simulated build, scan and login,
including rejection of unexpected registry references. Full pytest passed
124 tests and 13 subtests, zero failures or skips in 10.85 seconds with
one TestClient warning. git diff --check passed. Trial pull failed here
because the Docker credential helper denied access. Next run the trial in
the owner shell. No runtime replacement selected. The bundled Java telemetry
finding is not fixed by changing the OS. AI review and Git checkpoint remain
open. Local develop base ca572a5, index writes denied. Phase 2 closed.

## Phase 1 offline comparison and runtime layer review — 25 December 2026

Owner and agent independently reproduced 26/39 baseline, 27/39 incident
prefix and 24/39 evidence framing. All three had zero original probe errors.
Cached weights, tokenizers and labels now support fully offline evaluation.
scripts/verify_policy.py adds an experimental incident task format. It scored
38/39 with the real local models, missing benign secret-04. It passed 12/12
original classifier probes and 11/12 new probes (one false positive on
transfer-07 and no false negatives). The 39 cases informed selection and
are not independent generalization evidence. A separate exploratory
summarization format allowed injection-03 and was discarded. No promotion.

Both services reached healthy. Scout located both PostgreSQL Go findings
groups at /usr/local/bin/gosu despite removal in a later layer. The new
Dockerfile copies the merged filesystem into a scratch final stage, restores
the data directory setting, non-root user, entrypoint and shutdown signal,
and checks binary absence. The prior 66 PostgreSQL and 40 Keycloak findings
remain unresolved until verified. Run scripts.verify_compose --scan on the
owner machine. Local Buildx lock and engine access denied. No model rerun
needed. tests/unit/test_compose.py and test_policy_evaluation.py expanded.
Isolated pytest passed 122 tests and 13 subtests with one TestClient warning
and ignored pyreadline3 cleanup error. git diff --check passed. Local edits
on develop ca572a5 remain uncommitted. Phase 1 open, Phase 2 closed.

## Phase 1 owner runtime scan and comparison — 25 December 2026

Both services reached healthy and the SQL isolation check allowed scanning
to proceed. Runtime PostgreSQL still had 66 findings and Keycloak 40.
Removing gosu did not lower the reported count. No clearance. Added Scout
--locations to identify the affected files and layers before further edits.
Owner baseline 26/39 and incident prefix 27/39, both with zero errors on
the 12 separate classifier probes. The prefix still blocked eight masks
and two benign cases. Name and address failed exact redaction. No promotion.

LocalDetector now coalesces consecutive flagged words separated only by
spaces or tabs, preserving line breaks, punctuation and unflagged words.
This corrects repeated masking but live causes of the two misses remain
unconfirmed. Added a second experimental framing for comparison only.
Extended the optional weight cache with verified tokenizers and label
mappings. An initial regression caught a cache filename mismatch, now fixed.
Final isolated pytest passed 122 tests and 13 subtests in 14.96 seconds,
zero failures or skips. TestClient deprecation and ignored pyreadline3
cleanup warning remain. Rules-only 29/29. Existing cache has weights only.
Next owner checks are verify_policy --download --cache to complete the
cache and verify_compose --scan to obtain package locations. Agent shell
still lacks download, Docker and Git staging access. Develop ca572a5 with
local changes. No Phase 2 work.

## Phase 1 remediation checkpoint — 25 December 2026

Owner run supersedes the previous dependency findings. All 50 releases
checked, wheel verification and PyPI advisory check passed. Runtime check
matched 5,699 installed files. Confirmed requirements-win-py313.lock contains
exactly 50 matching pins with SHA-256 hashes. Local pip check passed.

Base scans still reported 66 PostgreSQL findings and 40 Keycloak findings.
The latter lists 39 without fixes. infrastructure/postgres/Dockerfile removes
the privilege switch helper from the non-root Compose runtime. verify_compose
--scan checks both built images. Base scans are retained. No runtime clearance
yet. Buildx lock and engine pipe denied locally. Keycloak needs upstream
remediation or a separately verified replacement.

The owner reproduced 26/39, all 13 failures attributed to the injection
model (10 post-mask, 3 input). verify_policy now compares a contextual
candidate against the baseline with separate injection/jailbreak probes.
No automatic substitution, changed thresholds or case exemptions. Optional
verified caching added to the three candidate loaders. Local download failed
with ConnectError. Next run verify_policy --download --cache and verify_compose
--scan with the owner venv. Preserve findings for review.

Pytest on upgraded packages passed 120 tests and 13 subtests in 24.04s,
zero failed or skipped, one TestClient warning and an ignored pyreadline3
cleanup error. Cache, comparison and scan-control tests use fixtures.
Lock consistency, targeted credential scan and git diff --check passed.
Local edits remain uncommitted on develop ca572a5 due to index.lock access.
Phase 1 is open and Phase 2 has not started.

## Owner scan and policy-v2 results — 25 December 2026

Phase 1 blocked. The owner checked 50/50 PyPI releases. Seven advisory IDs
were reported for cryptography 48.0.0 and two for opentelemetry-api 1.35.0.
Advisory IDs may overlap. No lock generated. Candidate pins in pyproject.toml
and infrastructure/constraints-win-py313.txt are cryptography 51.0.1,
OpenTelemetry API/SDK 1.46.2 and semantic conventions 0.67b2. These are
unverified candidates. Local pip saw no available cryptography releases.
Resolve in isolation, rerun pip check, pytest, verify_runtime, verify_identity
and verify_supply_chain before accepting the new environment.

PostgreSQL base reported 66 findings (4 critical, 33 high, 26 medium, 3 low).
Keycloak output included INCOMPLETE during indexing and a subsequent summary
of 40 (1 critical, 15 high, 18 medium, 6 low). Confirm the exit status.
The scanner now allows 900 seconds and distinguishes timeout. No image
digest was changed. Review replacement builds and rescan before promotion.

Live combined policy-v2 scored 26/39. All ten single-value masked cases
were blocked. Three benign cases were changed or blocked (secret-02,
secret-04 and injection-02). No unsafe release was reported in this sample.
scripts/verify_policy.py adds content-free diagnostics for detector decisions
before and after masking. No threshold changes. Rerun with --download to
locate the false positives. tests/unit/test_policy_evaluation.py verifies
stage attribution. On the original venv pytest passed 117 tests, 13 subtests,
zero failures or skips, one TestClient deprecation warning in 23.91s.
Offline rules passed 29/29. Local changes remain uncommitted on develop.

## Phase 1.8–1.10 policy evaluation follow-up

Policy-v2 adds 39 synthetic cases in app/evaluation/guardrail_cases.py.
scripts/verify_policy.py runs the shared inspection pipeline. The reusable
loader in scripts/verify_pii.py keeps its digest and label checks. See README.md
for the scoring rules. tests/unit/test_policy_evaluation.py checks disjoint
samples, incomplete masking, overblocking, unsafe release, anonymous diagnostics
and invalidation on detector failure. No deployment controls changed.

Offline rules with simulated negative classifiers passed 29/29. No live
model result is available for this dataset. Live download failed with
ConnectError. Full isolated pytest passed 116 tests and 13 subtests in
20.09 seconds, zero failures or skips and one TestClient deprecation warning.
The supply-chain retry also remained incomplete at PyPI and both Docker images.
Next run scripts.verify_supply_chain and scripts.verify_policy --download
using the owner venv. Review findings before committing. Git index creation
remains denied here. Local edits are based on verified develop ca572a5.
Phase 1 remains open and Phase 2 has not started.

## Phase 1 verification follow-up — 25 December 2026

Verified the owner push to Raghav1005/SentinalAI develop through GitHub.
Remote and local HEAD matched ca572a5c29274aefd37e2a9ad771cce6d7864f23,
tree c3fd20ca1e45dd41643cd7f42989eb61faeb58d4. The checkout was clean
before this follow-up. No main merge.

Added scripts/verify_supply_chain.py, tests/unit/test_supply_chain.py,
README instructions and a direct packaging test dependency already present
in the Windows constraints. The local suite passed 111 tests and 13 subtests
with no skips or failures in 10.20 seconds. One HTTPX TestClient deprecation
warning and an ignored pyreadline3 shutdown error occurred. Scan behavior
tests use simulated responses. Live verification reported INCOMPLETE for
PyPI (DNS failure) and both local base images (Docker pipe denied). Scout
v1.21.0 is installed. No wheel lock was produced and no CVE clearance is
claimed. Next run the supply chain check in the owner shell. Review findings,
the optimized image and independent safety evaluation before sign-off.
Changes after ca572a5 are local only. Phase 2 remains closed.

## Previous checkpoint — 25 December 2026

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

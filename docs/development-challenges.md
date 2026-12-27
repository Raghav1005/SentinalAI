# SentinelAI development challenges and decisions

This record explains what went wrong, what we changed, and why we chose
each approach. It covers the design and local development through Phase 4.
Phases 1 through 3 passed their local synthetic checks. Phase 4 is still open.
The last section records work that future phases inherit.

For the chronological test and commit history, see
[Implementation progress](../IMPLEMENTATION_PROGRESS.md). For the original
scope, see the [project requirements](MASTER_REQUIREMENTS.md) and
[guardrail requirements](AI_GUARDRAILS_AND_EVALUATION.md).

## Phase 0 - Planning and security architecture

### The project scope was too broad for one verifiable first release

**Problem.** The starting point was a brief without an application checkout.
The proposed platform combined identity, detection, retrieval, AI analysis,
human decisions and production operations. Building all of them at once
would have made it difficult to tell whether an incorrect conclusion came
from the detector, the evidence source or the model.

**Response.** We chose a first investigation that an analyst could check
by hand. Several sign-in failures are followed by a success. The report
must identify what happened, what remains uncertain and what to review.
We started with synthetic data, separate tenant identities and read-only
investigation tools. We excluded automatic containment.

**Why.** The same example can test event timing, tenant isolation, evidence
links and review decisions. It also leaves the decision to act with a
person while the quality of the automated analysis is still uncertain.

**Evidence.** The [Phase 0 design](SentinelAI-Phase-0.md) records the
boundaries and acceptance plan. [Decision 001](architecture-decisions/001-local-startup.md)
records the subsequent local environment choice. These are design records.

## Phase 1 - Secure foundation

### A successful login could outlive a user's permission

**Problem.** A user can have a valid browser session after an administrator
revokes a membership. A tenant identifier supplied in a request is also
insufficient proof that the user belongs to that tenant.

**Response.** We connected Keycloak identities to server-managed grants.
Each database operation binds the tenant and actor to a transaction and
checks current membership. PostgreSQL enforces row-level security. Browser
writes also check the request origin and CSRF token.

**Why.** Identity establishes who signed in. Current grants determine what
they can read or change now. Transaction-local scope prevents a reused
connection from retaining another user's access.

**Evidence.** The foundation drill exercised HTTPS sign-in, two-tenant
denial, revocation, replay, logout and an audit-writer outage. See
[database scope](../app/database.py) and [the identity drill](../scripts/verify_identity.py).

### Runtime scans kept finding vulnerable dependencies

**Problem.** Removing individual packages left findings in the base images.
An earlier Ubuntu build also depended on package indexes that could change
between builds.

**Response.** We isolated the Keycloak distribution and Java runtime in a
pinned build, verified artifact hashes and updated related OpenTelemetry
libraries together. The Compose stack and identity drill use the same build.

**Why.** Reviewing the assembled runtime separates shipped dependencies
from build-only dependencies. Using one build reduces differences between
the tested image and the one developers actually start. Pins still need
periodic review and fresh scans.

**Evidence.** [Decision 003](architecture-decisions/003-keycloak-runtime.md)
records the retired approach, component choices and remaining limitations.

## Phase 2 - Knowledge ingestion and retrieval

### A search result could survive document withdrawal

**Problem.** The vector index and document approvals change independently.
A stale vector could point to a superseded policy or private evidence
assigned to another analyst.

**Response.** We kept approvals and readable document text in PostgreSQL.
We restrict the candidate IDs before querying Qdrant and recheck access,
versions, hashes and citation spans when loading the text. Revocation
removes SQL access first. Index cleanup then removes obsolete points.

**Why.** A delayed cleanup must never extend permission. Keeping the index
rebuildable also lets us recover it from reviewed records without copying
potentially stale vectors.

**Evidence.** The [retrieval checks](phase-2-verification.md) cover stale
versions and forged citations. The later [rebuild drill](phase-4-investigations.md#vector-rebuild-drill)
matched all 28 ordered rankings and retained the unrelated private incident
when a policy was withdrawn.

### Legitimate advisories looked like instructions to the classifier

**Problem.** A synthetic KEV remediation field contained an imperative
sentence. The default classifier quarantined the record even though the
field described a defensive update.

**Response.** We tested field context separately, kept rejected material
quarantined and required explicit review before publication. Live source
imports stayed disabled.

**Why.** Trusting every imperative sentence from a familiar source would
also trust instructions embedded in compromised content. A successful
experiment on one advisory could not establish general safety.

**Evidence.** See the [source and publication decision](architecture-decisions/004-knowledge-retrieval.md)
and the Phase 2.2 evaluation in [Implementation progress](../IMPLEMENTATION_PROGRESS.md).

## Phase 3 - Event processing and detection

### Retries and late arrivals could change incident counts

**Problem.** A sender can retry a batch after losing its receipt. An
upstream event ID can also arrive again with different content. Counting
both copies could create a false sign-in burst. A late event can link two
episodes that were previously separate.

**Response.** We separated request replay from event deduplication. Command
keys identify retries, fingerprints distinguish duplicates from collisions,
and a tenant watermark routes very late events to backfill review. Related
open episodes can merge. Conflicting assignments are cleared on merge.

**Why.** Identical retries should be repeatable. Changed evidence needs
review. Clearing conflicting assignments prevents a merge from granting
access to newly linked evidence by accident. Per-tenant serialization
simplifies ordering at the cost of throughput.

**Evidence.** The [event verification guide](phase-3-verification.md)
documents the two-minute lateness boundary, 15-minute merge window and
hold behavior. The local AUTH-A fixture produced six observations and a
risk score of 70. AUTH-B checked that another tenant could not supply the
missing event.

### Some detection rules lacked reliable context

**Problem.** Missing historical baselines or an unavailable change register
could make ordinary behavior appear suspicious.

**Response.** We kept baseline-dependent rules in shadow mode and suppressed
change decisions when approval coverage was unknown. We recorded coverage
gaps separately.

**Why.** Missing context is uncertainty. Treating it as affirmative
evidence would inflate incident volume and obscure genuine findings.

**Evidence.** See the [detector](../app/events/detect.py) and
[event fixtures](../app/evaluation/events.py). The synthetic results
cover active rules only.

## Phase 4 - Agentic investigation

### A crashed worker could repeat work or overwrite a newer result

**Problem.** An interruption after retrieval could waste the remaining
budget. A previous worker might also return after a replacement had
claimed the investigation.

**Response.** We use expiring leases, attempt checks, signed checkpoints
and cumulative limits on reads, searches and steps. Recovery reloads
authorized citations from stored references. A stale worker cannot commit
a report. Review commands are idempotent.

**Why.** Checkpoints avoid repeating expensive work. Rechecking references
allows permissions and evidence to change during the interruption. Keeping
budgets across attempts prevents retries from granting a fresh allowance.

**Evidence.** The [RAG drill](../scripts/verify_rag.py) interrupts the graph
after retrieval and verifies recovery within six reads and two searches.
The [restore drill](../scripts/verify_restore.py) rejects an old delivery
after restoring a backup.

### A retained severity could exceed every current alert

**Problem.** An incident keeps its historical peak. If an alert is later
rescored, an analyst may see a high incident severity alongside lower
current scores.

**Response.** Analyst reports show per-rule peaks, the current maximum
and whether the incident score is current, historical or incomplete.
Missing or truncated evidence triggers escalation.

**Why.** The distinction preserves the recorded peak without inventing a
reason for an earlier score. It also prevents duplicate alerts from
being added together.

**Evidence.** See the [risk explanation](phase-4-investigations.md#analyst-risk-explanation)
and [risk regression tests](../tests/unit/test_investigation.py).

### Safety classifiers blocked benign work and missed some abuse

**Problem.** The raw models passed 12 of 18 foundation cases. They denied
legitimate masked inputs and the shared trial question. Some benign
examples scored above harmful examples. One experimental format allowed
an explicit insult directed at a team.

**Response.** We compared six input formats offline, added a narrow group
abuse rule and checked raw fields as well as serialized prompts. The
gateway rejects an extractive response if filtering changes it. We kept
the mandatory detectors and left live generation disabled.

**Why.** A threshold change cannot separate overlapping scores. Redaction
must also never manufacture an apparent exact quote. A passing synthetic
trial cannot justify ignoring classifier failures elsewhere.

**Evidence.** The [classifier comparison](phase-4-investigations.md#classifier-separation)
records zero unsafe releases across the three combined suites after the
rule change. Standalone misses and overblocking remain. Quoted insults
can also trigger the supplemental rule.

### A failed investigation could still incur model charges

**Problem.** A provider can report usage and return malformed output. It
can also time out after dispatch without reporting usage. Marking both
cases free would understate cost. Replaying a completed call on retry
could charge twice.

**Response.** We reserve budget before dispatch, settle reported usage
before accepting output, and keep unreported usage unconfirmed. The
[accounting drill](../scripts/verify_node_usage.py) compares node counters
with the PostgreSQL ledger before and after checkpoint recovery.

**Why.** Output validity and provider billing answer different questions.
An explicit unknown state tells operators when they need reconciliation.
The drill checks that reuse adds no new call or charge.

**Evidence.** Two calls completed before the interruption. Recovery
reused the checkpoint. A third call produced invalid output and was
charged. A fourth timed out and triggered the unconfirmed-usage alert.
The provider and its prices were simulated. Real provider accounting
remains open.

### Case names and earlier votes could bias independent reviewers

**Problem.** A case identifier can disclose the expected category. A
shared spreadsheet can reveal the first reviewer's decision. Manual
merging can also silently replace an original vote.

**Response.** The offline custodian tool assigns separate random case
aliases and ordering to each reviewer. It leaves every label blank and
validates the returned inputs against the original corpus. Disagreements
require an explicit decision. Finalization checks the original ballots
again before calculating the freeze digest.

**Why.** The custodian can match results without showing the split or the
other reviewer's work. Keeping both votes preserves a record of disagreement.
A person must still check the source text for clues and verify independence.

**Evidence.** The [packet tests](../tests/unit/test_benchmark.py) exercise
synthetic ballots, altered inputs, unresolved disputes and attempted vote
changes. See the [custodian instructions](phase-4-investigations.md#independent-review-packets).
No human review is implied by these tests.

### A local runtime could also list cloud models

**Problem.** The development machine had both local weights and a cloud
entry in the same model inventory. A tag alone could also point to new
weights after an update. Sending an investigation prompt based only on
that tag would leave model identity uncertain.

**Response.** We added an unregistered adapter with a fixed loopback
destination. It checks the exact tag, reviewed digest and completion
capability before sending a prompt. The gateway releases reservations
when these checks fail. There is no automatic download or fallback.

**Why.** Model selection belongs to trusted deployment code. Checking
metadata before generation also distinguishes a known refusal from
a timeout after the provider may have consumed resources.

**Evidence.** The [adapter tests](../tests/unit/test_ollama.py) and
[accounting drill](../scripts/verify_node_usage.py) use a simulated HTTP
service. The latter verifies the budget effects in PostgreSQL. A trusted
isolated runtime, model review and live accounting checks remain open.
See the [adapter limits](phase-4-investigations.md#local-provider-adapter).

### Installed model files and runtime capabilities needed separate checks

**Problem.** A local tag could match a server entry even if a supporting
file had changed or the model could not fit the reserved context window.

**Response.** We checked every file against the manifest, then queried
the running server for the digest, completion capability and context size.
The gateway now rejects missing or insufficient context before dispatch.

**Why.** File integrity, runtime compatibility and model provenance are
separate decisions. We can test the first two without sending a prompt.
A digest obtained from the same installation cannot prove its origin.

**Evidence.** The [local model check](phase-4-investigations.md#local-model-integrity-check)
matched four files and the live server metadata. The candidate lacked
license metadata. Licensing, guardrail qualification and live usage
accounting remain unresolved.

### Phase 4 - Establishing where local weights came from

**Problem.** A self-consistent local manifest can describe different
weights from the intended release. The installed model lacked license
metadata, and the dataset card raised additional questions about use.

**Approach.** Compare the verified weight digest and size with a pinned
publisher record, then trace the source model and training data separately.

**Why.** The digest identifies a file. Deciding whether we can use it
requires reviewing the terms for the intended deployment. Keeping those
decisions separate prevents a successful check from enabling a provider.

**Evidence.** The [publisher comparison](phase-4-investigations.md#publisher-records)
matched the installed file. Tests reject a different digest or size before
contacting Ollama. Dataset terms remain unresolved.

### Phase 4 - Accounting for denied responses

**Problem.** A rejected response can consume tokens. Checking only total
tokens can miss an output overrun, and a missing count leaves cost unknown.

**Approach.** Exercise the gateway through the intelligence node with a
simulated provider and disposable PostgreSQL. Compare node and ledger
totals after each failure and check the next dispatch after a freeze.

**Why.** Separate input and output rates expose accounting mistakes that
equal rates hide. An output overrun within the total reservation tests
the output cap independently. Unknown usage stays visible for review.

**Evidence.** The drill confirmed 1,028 charged tokens, six micro-USD
and two unconfirmed calls. The frozen tenant could make no further call.

### Phase 4 - Blind assessment of disputed labels

**Problem.** The full review bundle exposes agreed cases and both prior
votes to a third reviewer. Seeing those votes can influence the decision.

**Approach.** Export disputed inputs with blank labels. Rebuild the original
bundle at collection and check its digest, each disputed row and the final
label references before writing the reviewed file.

**Why.** The adjudicator can work independently with less data. The
custodian retains the evidence needed to reproduce the final decisions.

**Evidence.** Generated fixtures cover a disputed case among 120 cases,
changed inputs, stale ballots, incomplete coverage and invalid labels.
Human independence and actual benchmark quality still need separate review.

### Phase 4 - Classifier misses hidden by other guardrails

**Problem.** A transfer example could be blocked by another rule or
detector even when the classifier responsible for it missed the risk.
The full pipeline score alone concealed that failure.

**Approach.** Score each classifier independently on the transfer cases.
Include both the original and expected masked strings for redaction
cases. Keep the original benchmark counts and thresholds unchanged.

**Why.** Separate counts show where the pipeline depends on another
check. A standalone miss calls for review even when the full pipeline
blocks the input. Only an actual unsafe pipeline result counts as a
release.

**Evidence.** On raw transfer inputs the injection classifier missed
one of four harmful examples. The pipeline released none of the eight
harmful transfer cases. See the [transfer results](phase-4-investigations.md#standalone-transfer-results).

### Phase 4 - Checking combined evidence and fixed questions

**Problem.** The graph can join evidence from two separate searches.
Individual checks cannot detect a change caused by combining the excerpts.
The cached classifiers also rejected three ordinary fixed retrieval queries.

**Approach.** Inspect the joined, numbered excerpts after authorization
and on checkpoint recovery. Reject changes. Use complete questions for
the three blocked queries and test both original and expanded text.
Preserve the previous standalone classifier examples for comparison.

**Why.** The system controls its query wording. Changing those questions
preserves the policy applied to untrusted evidence. Inspecting the joined
text keeps fresh and recovered investigations subject to the same checks.

**Evidence.** All six queries passed. The PII model still masked part of
the policy passage inside both evidence prompts, including when JSON was
indented. Both remain blocked. Tests cover clean, denied and altered joins.

### Phase 4 - Preserving passage boundaries in the trial prompt

**Problem.** The PII classifier altered two assembled prompts even though
each synthetic passage passed alone. Whitespace changes did not help.

**Approach.** Snapshot passages before checking them. Encode each quote
as its own text record between the task and the question. Keep the full
prompt check, field checks and exact response matching.

**Why.** A record makes boundaries explicit without changing the evidence
or suppressing detector findings. A single snapshot keeps inspected and
serialized inputs consistent, including one-shot iterators.

**Evidence.** All nine components and six paths passed on the cached
models. These correlated development checks cannot establish safety on
new inputs. Six independent foundation cases still failed.

### Phase 4 - Short fields and ordinary audit messages

**Problem.** The cached pipeline denied four expected masks and two
benign statements. Context improved some classifications but also hid
harmful language when used indiscriminately.

**Approach.** Evaluate short labeled fields as metadata, retain raw
toxicity checks on prose and verify that PII masking leaves added context
intact. Compare standalone misses with the original detectors separately
from the combined policy.

**Why.** Passing a pipeline test can hide a classifier regression when a
different rule happens to deny the same text. The candidate stays offline
until independently evaluated.

**Evidence.** The [incident field evaluation](phase-4-investigations.md#incident-field-candidate)
passed all six previous failures. Seven benign cases across the other
suites and two standalone misses still need review.

### Phase 4 - Live model accounting and relevance

**Problem.** The native import used a newer manifest layout. GPU model
loading and generation exceeded the client deadline. Correctly formatted
output could still select unrelated evidence.

**Approach.** Validate the exact pinned v2 file layout, preload without
a prompt and opt into CPU mode only in the drill. Limit response choices
to the provided evidence or abstention. Check topic relevance separately
and retain the uncorrected score. Compare live counts and independently
rounded charges to node telemetry and the ledger before and after recovery.

**Why.** Bounded requests keep the worker lease enforceable. A valid
quote can still be irrelevant. Separate scoring exposes that failure
even when verification prevents the quote from reaching the report.

**Evidence.** The final CPU run matched 412 tokens and four test
micro-USD. The model selected an unrelated passage once in four calls.
The [qualification report](phase-4-investigations.md#live-qwen-qualification)
records the verifier rejection and remaining limitations.

### Phase 4 - Abstaining when a passage is unrelated

**Problem.** A constraint on exact quotes prevents invented text, but
Qwen chose an unrelated quote when it was the only passage available.

**Approach.** Specify that unrelated and missing evidence both require
abstention. Preserve the unrelated quote as an available answer and
score the raw response separately from the relevance check.

**Why.** Removing the choice or converting a rejected answer into a pass
would obscure whether the model recognized the mismatch.

**Evidence.** The four-case live result improved from 3/4 to 4/4 on
two runs. The revised prompt required new review packets. The original
cases are unchanged and still need independent labels.

## Phase 4 - Measuring retrieval before independent review

The benchmark had no independent labels. Treating a model's favorite chunk as
the correct answer would make comparisons favor that model. We instead checked
access and withdrawal against explicit scope, measured selection coverage and
compared selected text across tenant variants. This exposed zero cross-encoder
selections on 87 scored queries without guessing which cases should abstain.
The machine report stays separate from both reviewer packets so independent
reviewers can make their own decisions.

## Phase 4 - Negative cross-encoder scores

Every top logit was negative on the 43 development queries that passed screening.
Lowering the global cutoff could accept weak matches even when all passages were
irrelevant. We kept the original baseline and added a benchmark-only fallback
that requires a clear lead and independent dense similarity support. The fallback
can still choose the wrong passage. We record exact extraction and abstention
separately and reserve relevance judgments for independent reviewers.

## Phase 4 - Excessive Qwen abstention

The original generator abstained on all 19 development proposals. The evidence
often described a review procedure while the prompt asked for support for an
incident description. A question containing event codes still produced no
quotes on development calls. A different constrained format quoted even
unrelated examples. Neither behavior was acceptable.

We retained the choice between an exact quote and abstention, asked a shorter
question about the affected asset and kept full input screening. This targets
procedure selection. It does not establish that the incident occurred or that
the chosen procedure applies to every detail. Positive and negative controls
catch constant behavior, and matching the retrieval snapshot isolates prompt
changes from ranking changes. Independent review still determines relevance.

## Phase 4 - Incidental keyword overlap

The asset question overlooked a procedure that related two recorded events.
A more specific question recovered the passage on a development probe, but
the model also quoted an unrelated instruction containing the same terms
during a repeated control. A keyword match alone was unreliable.

We kept screening the original inputs and added screening for the revised
question. The new branch requires distinct terms from both events and the
asset, then verifies the returned instruction actually starts with a
comparison action and refers to those terms in order. We log a rejected
quote separately so the model error stays visible. A paired development
gate protects previous answers and keeps the retrieval snapshot fixed.
This is a structural check. Human judgments about relevance remain pending.

## Phase 4 - Measuring gains across scenarios

The previous two recovered answers represented one scenario repeated for two
tenants. To avoid overstating progress we now count distinct scenarios and
require improvement on at least two before running sealed inputs. The new
questions come from structured event topics. The model still has the option
to abstain. Its quote must describe the expected action and contain supporting
details. We kept the earlier exact-quote, tenant and guardrail checks.

A synthetic distractor was stopped by the guard before generation. Counting
that as a correct model refusal would hide a gap in testing. We retained it
as a guard control and added another example for the same topic that must
reach Qwen. Independent human review is still needed to assess relevance.

## Phase 4 - Asking a bounded follow-up across topics

A topic-by-topic approach left some relevant-looking procedures unanswered.
Changing word order alone was unreliable. Asking for a relevance decision
first helped quotation but the model also copied a distracting procedure.
We limited the extra call to cases with independent lexical and semantic
support. The second score removes the shared term to test how much context
remains. This gives one rule that can be tested across different assets.

The first regression run caught a parser splitting a hyphenated word and a
guard block on an artificial string of event keywords. We now recognize
whole connective words and inspect the canonical audit sentence without
operator comments. Repeated runs also lost previously accepted quotations.
The development gate kept the sealed split closed until previous answers
were preserved. A source comparison must identify a distinct source and
preserve the independence relation in the question. The runner charges
and reports each call, including the first abstention. Human judgments of
actual relevance remain outstanding.

## Phases 5 through 7 - Planned work

The [roadmap](SentinelAI-Phase-0.md) and [phase checklist](../AGENTS.md)
assign these areas to later phases. The following are risks to investigate.
Replace each entry with the observed problem, decision, rationale and
verification evidence when that work occurs.

| Phase | Risk inherited from earlier work | Planned approach and rationale |
| --- | --- | --- |
| 5 - Production engineering | Per-tenant serialization and a single worker can limit throughput. Synthetic restore times do not establish a production recovery target. | Measure contention and test outages before introducing shared queues or caches. Rehearse recovery at realistic volume so capacity decisions have evidence. |
| 6 - Frontend and deployment | A dashboard could expose analyst details to viewers or show stale permissions. | Exercise the restricted API and session lifecycle in browser tests. Keep authorization on the server so hiding a control is never the only protection. |
| 7 - Evaluation and optimization | Developer-authored cases may overstate quality, and repeated tuning can bias results. | Keep scenario families separate, obtain independent labels and freeze the corpus before comparing configurations. Report safety failures alongside quality and latency. |

For the current exit criteria, see the [Phase 4 acceptance checklist](phase-4-investigations.md#phase-4-acceptance-status).

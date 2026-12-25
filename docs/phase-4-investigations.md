# Phase 4 investigations

## Evidence and authority

Call preview with a server-resolved analyst grant, incident UUID and
expected revision. Supply the local Retrieval engine for contextual
evidence. The separate Reviews service requires that engine. Use only synthetic fixtures. The browser routes require explicit
registration and a separate worker.

The supervisor checks the active assignment and incident revision.
Missing observations and truncated alerts go directly to risk and
verification. Otherwise LangGraph runs timeline analysis and retrieval
in parallel. The join waits for both. At 100 rows the preview escalates
conservatively to preserve the read budget. No partial timeline is used.

| Rule family | Authorized corpus | Context sought |
| --- | --- | --- |
| AUTH | Sigma | Failed logons |
| ACCESS | Policy | Access permissions |
| CHANGE | Policy | Change approval or change control |

Only fixed queries enter retrieval. Each query passes through the
existing inspection, tenant filtering, ranking and citation validation
pipeline. One alternate query is allowed after an empty or unrelated
result, timeout or connection failure. Permission errors stop the run.
Source and phrase checks indicate possible relevance only. Analysts
must determine applicability. No technique attribution is inferred.
A password reset flag triggers escalation. Risk comes from the incident
and confidence is the lowest confidence among its returned alerts.

The report contains event IDs and fingerprints, counts, rule IDs,
severity, caveats, citation versions, hashes and spans. Retrieved text
is transient. For an ACCESS incident with verified context the graph
can suggest a manual access review. No permission changes are possible.

## Review and recovery

Reviews.start returns the draft and a server-generated run UUID.
Migration 009 stores an actor-bound digest of the canonical report
and its incident revision. Reviews.resume repeats the bounded graph
against current permissions and checks the digest. Changed results
require a new review. The service rechecks evidence in the transaction.
Use resume without a decision to read the current draft. The first
decision is final. Identical submissions replay, conflicting decisions
fail and escalation drafts cannot be approved. A decision records
intent only. The direct Reviews interface does not enqueue jobs.

This is recovery at the review boundary. A crash during graph execution
requires a fresh invocation. Each invocation has six logical evidence
reads, including incident snapshots, timeline, retrieval rounds and
final citation validation. Authorization checks and database internals
are separate. The 120-second deadline is cooperative. Timings are
milliseconds per node. No generative model is called.

## Queued investigations

Apply migrations 001 through 011. Construct Runs(Reviews(events, engine))
using the tenant's trusted Events and Retrieval services. Register it
with EventEndpoints(events, sources, runs=runs). In a dedicated process
with the same tenant configuration call runs.serve(stop) with a threading
Event. Setting the event drains the current delivery. The API process does
not automatically launch a worker. The isolated tests drive claim and
execute directly so they can interrupt individual deliveries.

Use an authenticated assigned analyst session. All mutations need
Origin, X-CSRF-Token and a UUID Idempotency-Key. Creation and review
also require If-Match with the quoted incident revision. The run UUID
is also the report identifier. The report's decision field contains the
final disposition, while review_status describes the original draft.

| Request | Result |
| --- | --- |
| POST /v1/incidents/{id}/runs | Send reason triage or verification. 202 returns run_id and status_url |
| GET /v1/runs/{id} | 200 returns queued, running, ready, cancelled or failed |
| POST /v1/runs/{id}/cancel | 202 cancels queued or active work |
| GET /v1/reports/{id} | 200 returns the verified draft and decision, 409 before publication |
| POST /v1/reports/{id}/reviews | 201 records approve, reject, escalate or request_investigation |

The last option records reinvestigate and creates one linked child in
the same transaction. Reuse the same command key to retry a submission.
A different decision under that key conflicts. Replay still checks
authorization and evidence. An incident revision change hides the old
run. Only the originating analyst can retrieve the report.

## Recovery and limits

Drain workers before upgrading. Migration 011 marks unfinished jobs that
already had a delivery attempt as failed because their previous consumption
is unknown. Submit those investigations again if they are still needed.

The tenant queue allows 50 waiting jobs and one active lease. Claiming
starts a 120-second wall clock deadline that includes retry delays. A
45-second lease renews when a node starts, a read is reserved or an output
is saved. An expired lease can be reclaimed within the original deadline.
The third failed delivery ends the job. In-flight I/O can finish after a
timeout or cancellation. The database checks the attempt, lease and
deadline before accepting the report.

Each queued run has 18 node entries, six logical evidence reads and two
retrieval rounds across all deliveries. Reservations commit before the
operation. Re-entering a completed node counts as a step but reusing its
output costs no additional evidence read. Exhaustion stops the run.
The worker only retries escaping timeout and connection failures, with
jitter. A crash between a reservation and a checkpoint can consume budget
without producing reusable output.

The graph re-enters at the supervisor. It reuses completed supervisor,
timeline and retrieval outputs independently. The checkpoint contains
counts, rule and risk fields, gaps, event references and citation metadata.
It excludes quotes, source URLs and raw log rows. Each output is signed
with a tenant key and bound to the run, analyst, grant version, incident,
revision, node and graph version. Key rotation invalidates old checkpoints.
Current SQL membership and assignment gate each reservation. Recovery
reloads referenced chunks under the current catalog policy and checks
content, offsets and guardrails. Verification and report rendering repeat.
Terminal state changes clear checkpoint data in the same transaction.

## Report retention

Migration 010 stores a reference-only report and timing metrics with
the review digest. The API checks the digest, event fingerprints and
current citation visibility before returning the draft or recording a
decision. This path avoids regenerating a report during a browser request.

For synthetic development, a draft becomes inaccessible to the analyst
90 days after publication. Runs.serve checks for expiry on startup and
hourly, deleting at most 100 drafts per batch. Full batches prompt another
check after one second. A hold on any linked observation blocks deletion
without extending analyst visibility. The next sweep after release can
delete the draft. Worker downtime delays physical cleanup. Job counters,
review digests, decisions, audit records and backups have separate lifetimes.

## Remaining work

Add redacted viewer reports, safe analyst notes, operational alerting and
broader agent evaluation. Confirm retention with the data owner and
review relevance before enabling real data.

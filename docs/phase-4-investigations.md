# Phase 4 investigations

## Evidence and authority

Call preview with a server-resolved analyst grant, incident UUID and
expected revision. Supply the local Retrieval engine for contextual
evidence. The separate Reviews service requires that engine. These are
internal Python interfaces for synthetic fixtures. No browser endpoint
or background runner is enabled.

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
intent only. Reinvestigation does not enqueue another job.

This is recovery at the review boundary. A crash during graph execution
requires a fresh invocation. Each invocation has six logical evidence
reads, including incident snapshots, timeline, retrieval rounds and
final citation validation. Authorization checks and database internals
are separate. The 120-second deadline is cooperative. Timings are
milliseconds per node. No generative model is called.

## Remaining work

Add leased jobs with cancellation and fencing, intermediate checkpoints,
retention cleanup, tenant concurrency limits, report versioning, protected
HTTP routes, structured analyst notes, linked follow-up runs and broader
agent evaluation. Recheck approval semantics and guidance relevance on
reviewed datasets before enabling any real data.

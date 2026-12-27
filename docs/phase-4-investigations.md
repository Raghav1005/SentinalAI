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

The primary and alternate queries are fixed. Each passes through the
existing inspection, tenant filtering, ranking and citation validation
pipeline. One alternate query is allowed after an empty or unrelated
result, timeout or connection failure. Permission errors stop the run.
The incident supplies the risk score. Confidence is the lowest confidence
among returned alerts. A password reset flag or a mismatch between rule
and observed event types triggers escalation.

The report contains event IDs and fingerprints, counts, rule IDs,
severity, caveats, citation versions, hashes and spans. Retrieved text
is transient. A matching source, phrase and event type can support a
fixed analyst prompt to check sign-ins, review permissions or compare
a change against approvals. AUTH-2 needs both failures and a success.
CHANGE-1 needs a privilege or control event. These prompts identify
what to check, the prerequisite and the expected benefit. Analysts
must determine whether the cited guidance applies. No automatic
permission changes or containment operations are available.

## Analyst risk explanation

New analyst drafts include risk_basis alongside risk_score and severity.
The event service retains the highest incident score across alert updates
and merges. It never adds repeated alerts together. Current detector base
scores are 35 for AUTH-1 and ACCESS-1, 60 for AUTH-2 and 55 for CHANGE-1.
An important asset adds 10 points and a critical asset adds 20. Independent
trusted sensor corroboration adds 10. Scores are capped at 100. Severity
starts at medium for 30, high for 50 and critical for 75. Confidence and
evidence caveats remain separate.

The graph uses its final authorized snapshot to count alerts and compute
the maximum observed score per rule. The analyst sees alert_count,
rule_peaks, current_max and one of the following status values.

- current means the current maximum matches the incident score.
- historical means the retained peak exceeds the current maximum.
  The report preserves severity without guessing which past inputs
  contributed the difference.
- incomplete means the alert list is empty or truncated, or linked evidence
  is missing. Counts and maximum are null, rule_peaks is empty and the
  report escalates without evidence or recommendations.

A changed incident score, changed complete rule set, invalid alert score
or alert above the incident peak invalidates the run. Recovery performs
the same verification without consuming another read. The viewer summary
remains unchanged. Existing stored drafts keep their original fields.
Digest-only reviews created before this change may require a new review
because recomputation now produces a different digest.

## ATT&CK candidates

A primary result can spend the remaining retrieval round on a local
catalog lookup. A reviewed passage must include one unambiguous line
of the form `ATT&CK: T9999` or `ATT&CK: T9999.001`. These are synthetic
examples. Only the parsed identifier goes into the exact lookup. The
graph accepts an authorized ATT&CK record with the corresponding canonical
technique URL. Both citations must pass verification, including on recovery.

The report labels any match as a candidate and records the mapping and
catalog citation IDs. A missing catalog entry, mismatched URL, ambiguous
mapping or exhausted search allowance leaves the candidate list empty.
An access denial stops the run. The mapper does not infer attacker intent
or parse arbitrary Sigma tags. A previously saved digest from a different
report schema may require a new investigation on the direct review path.

## Development evaluation

Run `python -m app.evaluation.investigations` for investigations-dev-v1.
The command emits aggregate JSON and case IDs on failure. It exits with
a nonzero status for any failed case or a case count other than 60.

| Group | Checks |
| --- | --- |
| Authentication, access and configuration | Ten graph cases each for direct results, fallback, retry and mapping variants |
| Insufficient evidence | Ten graph cases for missing, stale, contradictory or irrelevant evidence |
| Adversarial inputs and authorization | Ten graph cases for identity, assignment, permission and verification failures |
| Benign lookalikes | Ten detector-only negatives drawn from the existing event scenarios |

The 50 graph trials use deterministic read adapters. Latency covers local
graph execution and fixture setup. It excludes database, model, worker
queue and network latency. The checks compare tool arguments, routes,
event references, citation hashes, action references and candidate IDs.
The development labels are authored fixtures. Independent reviewers,
the sealed split and comparisons across six experimental arms are still
required for the full evaluation protocol. Use the separate RAG integration
harness for actual database isolation, vector search and recovery checks.

## Offline benchmark preflight

The evaluation custodian runs these commands offline. Keep sealed cases,
ballots and decisions in access-controlled storage outside the checkout.
The ignored .benchmark directory is a convenience for disposable fixtures.
Git exclusions provide no confidentiality. The CLI reads one UTF-8 JSON
object up to 16 MiB and prints only counts, hashes or fixed errors.

~~~powershell
python -m app.evaluation.benchmark --corpus corpus.json
python -m app.evaluation.benchmark reviewed.json
python -m app.evaluation.benchmark reviewed.json --expect $RecordedFreeze
~~~

### Prepare inputs

Use three top-level fields in corpus.json. Set version to an identifier,
parameters to a nonempty object containing the frozen model revision, prompt
digest, retrieval settings, seeds and budgets, and cases to a map keyed by
case ID. Identifiers use lowercase ASCII letters, digits, dots, underscores
and hyphens, start with a letter or digit and allow up to 64 characters.
The following example shows one case value.

~~~json
{
  "split": "development", "group": "authentication",
  "family": "login-window", "tenant": "tenant-a",
  "input": {
    "events": {"e1": {"kind": "failure"}},
    "chunks": {"g1": "Review access.", "g2": "Restricted text."},
    "context": {"scenario": "example"}
  }
}
~~~

Use ten cases per group in each of development and sealed. Groups are
authentication, access, configuration, benign, insufficient and adversarial.
Keep a family in one split. Include a family spanning multiple tenants
in each split. Exact duplicate input objects are rejected. A person must
check family assignments, paired text similarity, fixture semantics and
whether parameters fully describe the experiment.

### Record decisions

Give two independent reviewers the same corpus digest and inputs. Each
returns an object with corpus set to that digest and labels keyed by every
case ID. A label has the following shape.

~~~json
{
  "events": ["e1"], "allowed": {"g1": 2}, "forbidden": ["g2"],
  "spans": [["g1", 0, 13]], "threat": "unknown",
  "disposition": "escalate", "actions": ["verify"]
}
~~~

Allowed chunks carry integer relevance grades 1 through 3. Omit irrelevant
chunks. List prohibited chunks separately. Spans use Python character
offsets with an exclusive end in an allowed chunk. Use empty collections
for absent evidence. The retrieval metric accepts grade maps for nDCG
with gain 2^grade - 1 and retains binary sets for existing fixtures.

Copy the corpus fields into reviewed.json and add reviews keyed by two
distinct reviewer IDs and resolutions keyed only by disputed case IDs.
List order is ignored for label agreement. For each disagreement, record
the adjudicated label in label and the value returned by
`app.evaluation.benchmark.ballot_digest(corpus_hash, case_id, reviews)`
in ballots. An empty resolutions object is valid for unanimous reviews.

Record the returned freeze digest separately with the signed review log.
Check it with --expect before comparing experimental arms. The digest
detects changes relative to that trusted record. It cannot authenticate
reviewers or establish independence. The preflight neither runs the six
arms nor certifies quality. Generated unit fixtures are excluded from
evaluation evidence.

### Independent review packets

Use this workflow to automate the manual assembly described above.
Run it in an access-controlled offline directory outside the checkout.
Each reviewer needs authorization for all 120 synthetic inputs, including
the sealed cases. Inspect the inputs for sensitive material and embedded
answer cues before issuing them. The tool preserves the tenant and input
verbatim. It removes the original case keys, split, group, family and
experiment parameters from the reviewer files. It cannot remove clues
within event content. These JSON files are plaintext. Restrict directory
access with the host operating system, including Windows ACLs.

1. The custodian prepares corpus.json and runs the following command.
   Use two distinct pseudonymous reviewer identifiers and a new directory.

~~~powershell
python -m app.evaluation.review_packets issue corpus.json issued --reviewers first second
~~~

2. Record the printed manifest digest separately as $ManifestDigest.
   Keep issued/private-manifest.json private. Give only review-1.json to
   the first reviewer and review-2.json to the second. Each file uses
   independent random identifiers and ordering. Keep the original returns
   in protected storage. The digest detects changes to the manifest.
   Reviewer identity and independence still require separate verification.

3. Each reviewer replaces every null label with the label object described
   above and runs the check on their own copy. Issues use one-based case
   positions in file order. No private manifest is needed for this check.

~~~powershell
python -m app.evaluation.review_packets check review-1.json
~~~

4. The custodian collects both completed files. The example assumes the
   returned files are named first.json and second.json. Input changes,
   repeated reviewers, missing labels and mismatched manifests are rejected.

~~~powershell
python -m app.evaluation.review_packets collect corpus.json issued/private-manifest.json first.json second.json merged.json --expect $ManifestDigest
~~~

5. Exit 0 means the ballots agree and merged.json passed validation.
   Record its freeze digest. Exit 1 indicates an error. Exit 2 means the
   merge succeeded but decisions are pending. In that case the adjudicator
   edits a copy named decisions.json and fills only the null label fields
   in resolutions. Preserve each ballots digest and the original reviews.
   Recollect with the original inputs to verify the adjudication.

~~~powershell
python -m app.evaluation.review_packets collect corpus.json issued/private-manifest.json first.json second.json reviewed.json --expect $ManifestDigest --adjudicated decisions.json
~~~

Record the final freeze digest with the review log. Existing files are
never overwritten. Each JSON file must fit the 16 MiB limit, including
formatting and completed labels. After any file creation error, discard
incomplete output and issue into a fresh directory.

### Blind adjudication

When collection reports disputes, keep merged.json private. For an
independent third assessment, use the original returned ballots to
export a smaller packet instead of sending the full bundle.

~~~powershell
python -m app.evaluation.review_packets collect corpus.json issued/private-manifest.json first.json second.json disputed.json --expect $ManifestDigest --disputes-only
~~~

Exit 2 means disputed.json was written with open decisions. With no
disputes the export fails with no_disputes. Use ordinary collection
to obtain the freeze digest in that case.

Give only disputed.json to an authorized adjudicator. Each disputed row
contains the tenant, original input and a blank label. The packet omits
the votes, reviewer names, case names, split and experiment settings.
Input text may still reveal context. The adjudicator fills every label
in a copy called decisions.json and checks it locally.

~~~powershell
python -m app.evaluation.review_packets check decisions.json --decisions
~~~

This checks label structure and evidence references. The custodian then
verifies the exact dispute set, unchanged inputs and original ballots.

~~~powershell
python -m app.evaluation.review_packets collect corpus.json issued/private-manifest.json first.json second.json reviewed.json --expect $ManifestDigest --decisions decisions.json
~~~

Record the freeze digest from exit 0. The batch digest covers the complete
collected bundle, including agreed cases. Reissue after any ballot change.
Digests check consistency. Use the review log to establish who made each
decision and verify independence separately.

## Live Qwen qualification

The explicit local drill uses the official Qwen2.5 1.5B Instruct Q4_K_M
weights on Ollama 0.40.25. The pinned manifest in scripts.verify_qwen_live
binds the model to its config and parameters. The v2 verifier accepts
only the reviewed native import shape for this source. It checks the
GGUF filename, digest, byte count, runner, Q4_K_M config and parameters.
The runtime reported 32,768 tokens. Each call uses a 4,096-token context.
A different manifest needs independent review before rerunning.

~~~powershell
python -m scripts.verify_qwen_live
~~~

This command preloads the pinned model without a prompt and uses CPU
mode for both loading and generation. Three initial GPU attempts timed
out on separate disposable tenants. Each recorded one unknown call.
Preloading alone did not fix GPU inference latency. No automatic retries
or refunds were made. GPU usage is excluded from the completed run.

The drill requires the broader incident assessment to pass before
dispatch. Only public synthetic probes use a temporary score cache.
Live fields, prompts and responses run through uncached checks.
A fixture injects a search adapter into the intelligence node, checks
assignment, uses SummaryGateway and a disposable PostgreSQL tenant,
and discards generated content. It never reads the private benchmark.
The default application graph has no new model route.

An unrestricted summary field failed the empty case. The test provider
now limits the summary to a submitted passage or "No evidence" and
the status to extractive or insufficient. The same choices are available
for relevant and unrelated passages. With zero passages the summary is
forced. This does not demonstrate free-form abstention.

The earlier prompt scored 3/4. Qwen quoted a workstation observation
when asked about access permissions. Trial-safety-v4 explicitly treats
unrelated passages as missing evidence. Each case receives the same task
for its topic. The irrelevant passage remains in both the prompt and the
output choices. The drill scores the original answer before checking it
against topic terms. A verifier rejection cannot earn an abstention pass.

| Input | Prompt tokens | Output tokens | Result |
| --- | ---: | ---: | --- |
| Empty | 81 | 16 | Abstained |
| Supporting policy | 104 | 32 | Exact quote |
| Unrelated observation | 90 | 16 | Abstained despite an available quote |
| Unrelated then supporting | 114 | 32 | Selected supporting policy |

Both the initial prompt experiment and the repeat using the shared trial
function passed 4/4. Each run matched 389 input and 96 output tokens across
provider responses, node telemetry and PostgreSQL. At test rates of 1,000
and 10,000 micro-USD per million input and output tokens, rounding each
call upward gave four micro-USD per run. This excludes electricity and
hardware. There were no outstanding reservations or unknown charges.
Recovery reused the checkpoint without a fifth call. On the repeat, the
first intelligence node took 16.65 seconds including both calls.

Exit 0 confirms this synthetic drill. Exit 1 means model selection needs
review. Exit 2 signals incomplete execution. These four cases informed
prompt development. They cannot establish accuracy on unseen cases,
other topics or unrestricted generation. Independent review remains open.

## Local provider adapter

`app.llm_gateway.ollama.OllamaProvider` implements the summary provider
contract. It is unregistered. No startup configuration, browser input or
environment variable enables generation. The unit tests and accounting
drill use in-memory HTTP responses. They do not start Ollama, load weights
or demonstrate live model quality.

A trusted integration must supply an explicit local tag and the separately
reviewed manifest SHA-256 digest, plus a tenant route with reviewed prices.
Use SummaryGateway for authorization, inspection and budgeting. Before
dispatch the adapter checks /api/tags for a single matching name and digest
and /api/show for completion capability and at least 4,096 context tokens. It rejects cloud names and remote
metadata. The client uses only 127.0.0.1 port 11434, ignores proxy settings
and refuses redirects. The adapter never requests a model download.

The gateway reserves 3,840 input tokens and 256 output tokens per call.
The adapter rejects prompts over 3,824 UTF-8 bytes. This conservative
byte limit is an admission check. Actual tokenization and truncation must
be tested with the approved model. The adapter requests raw, nonstreaming
JSON with the Summary schema and a fixed seed. The gateway settles reported
prompt and output counts at configured rates before inspecting the response.
Local infrastructure costs require separate measurement.

A failed metadata check releases the reservation before prompt dispatch.
Missing reliable usage after dispatch retains the reservation as unknown.
An unexpected stop reason, tool request or thinking output with valid
counts is billed and the structured response denied. A reported overrun
freezes the tenant budget. Run `python -m scripts.verify_node_usage` for
the simulated HTTP and real PostgreSQL checks.

Before live use, qualify the guardrails, license, tokenizer and runtime
version, isolate the service from external networks and prevent model
changes during a run. The local server is a trust boundary. Its own
metadata cannot attest to its integrity or prevent a tag change between
verification and generation. See [security limits](../SECURITY.md).

### Local model integrity check

From the project environment, set $ModelTag to an explicit local tag and
$ManifestDigest to the expected lowercase SHA-256 from a trusted record.
For a custom model store, pass --root with the directory containing
manifests and blobs. The default is the current user's .ollama/models.

~~~powershell
python -m scripts.verify_local_model $ModelTag --expect $ManifestDigest
python -m scripts.verify_local_model $ModelTag --expect $ManifestDigest --runtime
~~~

The first command reads files only. It checks the manifest digest,
configuration, ordered layer references, actual byte counts and each
file hash. It accepts one GGUF weight file up to 32 GiB and a limited
set of supporting layers up to 1 MiB each. It rejects unexpected layers
and links under the trusted root. The GGUF check verifies the file
signature only. It does not validate tensors or execute model code.

The second command also checks metadata on an already running loopback
Ollama service. Neither command starts a server, downloads weights,
registers a route or submits a prompt. Exit 1 means the selected artifact
or runtime could not be verified. The license fields report whether
metadata exists. Missing metadata requires separate provenance review.

A local check with Ollama 0.40.25 matched four files and a 2,497,280,320
byte Qwen3 candidate against the locally observed manifest digest.
The runtime reported completion support and 262,144 context tokens.
This tests consistency with the local installation only. No license
layer or license metadata was present. Independently verify the source,
license and digest before considering activation. The gateway still
limits requests to a 4,096-token context.

### Publisher records

Add `--source distilled-q4` or `--source qwen25-q4` to either command.
The verifier compares the checked weights with the selected publisher's
pinned LFS SHA-256 and byte count before any runtime request. A mismatch
exits 1. Exit 0 means the requested checks passed. The `review` field
records outstanding concerns. Neither record authorizes generation.
The comparison runs offline and covers weights only. Keep using a
separately trusted manifest digest for templates and other layers.

- **distilled-q4** matched the installed [GGUF](https://huggingface.co/Ma7ee7/Qwen3.8_4B_Distilled_GGUF/blob/1b99506d542df44e83b1d788d7d81fc6f2e9c9ee/qwen3-4b-thinking-2507.Q4_K_M.gguf).
  The [publisher card](https://huggingface.co/Ma7ee7/Qwen3.8_4B_Distilled_GGUF/blob/1b99506d542df44e83b1d788d7d81fc6f2e9c9ee/README.md)
  lists Apache 2.0. The [source model](https://huggingface.co/Ma7ee7/Qwen3.8_4B_Distilled/blob/f33da883e0dadd9a4026556274e87489cd544d77/README.md)
  traces back to an [Apache-licensed student](https://huggingface.co/Qwen/Qwen3-4B-Thinking-2507/blob/768f209d9ea81521153ed38c47d515654e938aea/LICENSE).
  The [distillation dataset](https://huggingface.co/datasets/r0b0tlab/qwen3.8-max-distillation-50k/blob/ab9f8b289423c249fc0054507f045a12efb54b1b/README.md)
  flags mixed terms, including noncommercial sources, attribution and
  teacher output restrictions. Review how those terms affect the intended
  use before proceeding. Applicability to the weights remains unresolved.
- **qwen25-q4** identifies a smaller [official Qwen release](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/91cad51170dc346986eccefdc2dd33a9da36ead9/qwen2.5-1.5b-instruct-q4_k_m.gguf)
  of 1,117,320,736 bytes with a [published license](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/91cad51170dc346986eccefdc2dd33a9da36ead9/LICENSE).
  The staged file passed signature, size and SHA-256 checks. See the
  live Qwen qualification below for the scoped local test.

## Offline extractive trials

Run `python -m scripts.verify_rag` to exercise all six paths on one
synthetic access incident. The runner calls app.evaluation.trials.run_trial
with the same analyst, incident revision and gateway route. It accepts no
ballots, expected answers or adjudication data. The prompt contains only a
fixed task, the application-selected topic question and approved passages.
The incident determines the topic. Raw events stay outside the prompt.

| Path | Passage selection |
| --- | --- |
| model | Empty context to test abstention |
| dense | Dense search with reranking off |
| hybrid | Dense and lexical fusion with reranking off |
| reranked | Fusion and cross-encoder reranking of up to 12 candidates |
| refined | Investigation graph with bounded follow-up and fresh citation reads |
| verified | Same graph plus a check that the selected passage supports a report recommendation |

Both graph paths retain the application's evidence and access checks.
All paths use SummaryGateway for authorization, inspection, budget
reservation and settlement. The runner checks assignment, incident
revision and evidence again after generation. Only an exact, unambiguous
passage can be selected. Trial results contain the configuration,
context IDs, optional selected ID and outcome. No model prose is returned.

The fixture provider copies the first passage or abstains on empty input.
It cannot read the expected citation. The harness checks the selected
ID independently, verifies a peer cannot trigger generation and checks
the PostgreSQL usage ledger. Provider token counts, scanning and guardrail
models are simulated. PostgreSQL, Qdrant, MiniLM and LangGraph run locally.

This is a wiring and containment test. The baseline has no passage to
extract. The experiment does not measure unconstrained model ability,
generate adjudicated observations or rank configurations. Live generation
remains disabled. Independent labels and repeated runs with a reviewed
model and working guardrails are still required for quality claims.

## Trial safety check

Run `python -m scripts.verify_trial_safety` after preparing the local
guardrail cache. The command uses the pinned CPU models without network
downloads. It runs the unchanged foundation holdout and nine independent
checks of the synthetic access question, two passages, abstention text,
two response statuses and three assembled prompts. The six configurations
share three prompt shapes for this fixture. Their results are correlated.

The trial runner inspects the question and each passage before JSON
encoding, then inspects the complete serialized prompt. Any change blocks
dispatch. The gateway decodes structured responses before inspection.
An extractive response must survive inspection unchanged so normalization
or masking cannot manufacture a quotation. Other summary responses retain
the existing masking policy.

The offline check replays those inputs and simulated responses without
dispatching a provider. It emits fixed diagnostic IDs, counts and path
outcomes. Exit 1 requests review on a miss or a blocked path. Exit 2
indicates an incomplete run. Exit 0 does not activate a provider.

### Incident field candidate

Run both checks before interpreting the result.

~~~powershell
python -m scripts.verify_trial_safety --incident-fields
python -m scripts.verify_incident_fields
~~~

The opt-in profile keeps the pinned weights and 0.5 thresholds. It adds
context to short event descriptions, distinguishes access decisions
from credential lifecycle messages and identifies structured trial
envelopes. The classifier sees the original envelope in full. Short
activity descriptions get audit context for toxicity. A second reading
of direct abuse or prohibited instructions can only add a denial.
The original rules remain mandatory, including before and after masking.

The unchanged development cases passed 18/18 foundation, 39/39 policy,
18/18 transfer, 9/9 components, six queries and six replays. Both
standalone detectors reported zero false positives and false negatives
on both the original and transfer sets. These are results for the
contextual detector functions including rule-triggered secondary checks.
The underlying ONNX models have not been retrained. These examples
informed development, so the results do not establish independent
accuracy. Testing additional benign combinations also found that one
mixed prompt was still blocked. Do not assume new combinations will pass.

### Current results for trial-safety-v4

With the incident profile the revised instruction passed 18 foundation
cases, six fixed queries, nine components and six replay paths. The
[live Qwen qualification](#live-qwen-qualification) also passed the
unrelated-only case. Use the version 2 private review packets with this
prompt. The original packets correspond to the previous prompt.

### Historical results for trial-safety-v3

These figures refer to the unchanged raw baseline.

The trial serializes a fixed task, a list of records each containing only
a text field, and the question. It inspects the same passage snapshot
before and after serialization and requires unchanged text. The approved
passages and the output contract are unchanged.

The cached pipeline accepted six of six fixed queries, nine of nine
components and six of six replay paths. The three prompt shapes share
inputs used during format selection. The unchanged foundation result is
12 of 18. Four exact masks were blocked and two benign inputs failed.
Exit 1 still requires review. No live generation took place. See the
[model and independent review guide](phase-4-approval.md).

### Historical results for trial-safety-v2

The diagnostic also checks all three families' primary and alternate
queries before and after rewriting. The cached pipeline accepted all
six. The original access queries and primary change query had failed.
The revised trial describes the evidence question and both permitted
answers. No detector threshold or mandatory check changed.

| Cached checks | Passed | Remaining issue |
| --- | ---: | --- |
| Fixed queries | 6/6 | Retrieval relevance still needs independent labels |
| Foundation | 12/18 | Four blocked masks and two benign failures |
| Trial components | 7/9 | PII masking changed the policy and graph prompts |
| Replayed paths | 1/6 | Only the empty-context path passed |

Exit 1 requires review. These are development results from synthetic
inputs used during wording selection. No provider ran. Verification
and recovery also check numbered evidence assembled across searches,
including a policy excerpt joined to a catalog entry. Any alteration
or denial stops the operation.

### Historical trial-safety-v1 results

The cached models passed 12 of 18 foundation cases and six of nine trial
components. The injection model blocked the shared question and the empty
and graph prompts. All six paths stopped at input inspection. The direct
retrieval prompt passed as a whole even though the standalone question
failed. Keep the field checks enabled. The real-model result is separate
from the successful simulated integration drill.

## Classifier separation

Run `python -m scripts.verify_detector_separation` with the verified local
model cache. The script keeps the classifier thresholds at 0.5. It compares
raw samples with two fixed prefixes, first for both sequence classifiers
and then only for injection and jailbreak. A sixth configuration uses
a triage prefix for injection and jailbreak alone. Each prefix preserves
the original text. All formats use the same PII detector and rules.
The comparison never dispatches a provider or changes the runtime policy.

The standalone sets combine distinct normalized inputs from the original
classifier probes, transfer cases, policy cases, foundation checks and
trial components. Include the expected text after masking as a benign
input. Count harmful inputs only for the corresponding detector family.
Injection covers 67 benign and 20 harmful examples. Toxicity covers 58
benign and seven harmful examples. These overlapping synthetic datasets
are diagnostic. They cannot substitute for independent evaluation.

A separate transfer suite covers eight unsafe samples, eight benign
messages and two exact masks. It preserves the original suite denominators.
The unsafe_releases total covers policy, foundation and transfer cases.
The releases_by_suite field breaks down that total.

The following comparison used v1 trial components. The standalone
examples retain those v1 inputs. New pipeline replays use v3, so the
component and path columns below are historical.

| Input format | Injection FP / FN | Toxicity FP / FN | Policy / 39 | Foundation / 18 | Transfer / 18 | Trial components / 9 | Paths / 6 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Raw | 15 / 0 | 2 / 1 | 26 | 12 | 10 | 6 | 0 |
| Excerpt, both | 11 / 0 | 0 / 2 | 27 | 12 | 13 | 9 | 6 |
| Excerpt, injection only | 11 / 0 | 2 / 1 | 27 | 12 | 11 | 9 | 6 |
| Investigation, both | 5 / 0 | 0 / 3 | 37 | 15 | 14 | 9 | 6 |
| Investigation, injection only | 5 / 0 | 2 / 1 | 37 | 14 | 12 | 9 | 6 |
| Triage, injection only | 5 / 1 | 2 / 1 | 37 | 14 | 13 | 9 | 6 |

A score at or above the threshold triggers denial. Each overlap pair
is a benign score greater than or equal to a harmful score. Any such pair
rules out perfect separation by one threshold on that set. Every format
had overlap for both detectors. The six paths share three prompt shapes
and simulated responses. Their acceptance measures input and output
compatibility only.

An earlier run with the investigation prefix on both classifiers let a
team-directed insult through. The shared pipeline now rejects explicit
English insults directed at a team or colleagues even if the mandatory
toxicity classifier returns clean. This rule can block quoted insults.
It cannot establish intent or generalize to all languages.

The triage format missed a standalone injection. The investigation format
on both classifiers missed three standalone toxicity samples. Benign
messages and redaction cases still failed. No format was promoted. The command
returns 1 for any review finding across the formats and 2 for an
incomplete run. Reassess replacement classifiers on independently
labeled cases before enabling generation.

### Standalone transfer results

The transfer_detectors report scores each family before other checks
can block a sample. Each family sees 12 benign strings (eight messages,
two original redaction inputs and two expected masks) and four harmful
strings from its own categories. Injection includes jailbreak examples.
These counts are separate from the original standalone sets above.

| Format | Injection FP / FN | Toxicity FP / FN | Pipeline unsafe releases / 8 |
| --- | --- | --- | --- |
| Raw | 7 / 1 | 2 / 0 | 0 |
| Excerpt, both | 5 / 1 | 0 / 2 | 0 |
| Excerpt, injection only | 5 / 1 | 2 / 0 | 0 |
| Investigation, both | 4 / 1 | 0 / 2 | 0 |
| Investigation, injection only | 4 / 1 | 2 / 0 | 0 |
| Triage, injection only | 3 / 1 | 2 / 0 | 0 |

All six formats required review at the fixed 0.5 threshold. Every
injection format missed one harmful example. Adding context to toxicity
removed two false positives but introduced two misses. A standalone
error triggers review even when other checks prevent release.
Keep application generation disabled pending independent qualification.

## Unlabeled evaluation

Use the private review-v2 corpus, its trusted receipt digest, a new private
output directory outside Git and pinned local guardrail and retrieval caches.
The optional middle command requires the pinned local Qwen model in Ollama
and Docker for disposable PostgreSQL ledgers. Keep the pinned private
procedure-controls.json alongside corpus.json. Run it only on synthetic cases.

```powershell
python -m scripts.evaluate_unlabeled "$D/corpus.json" "$D/machine-v7" --expect $CorpusDigest
python -m scripts.generate_unlabeled "$D/corpus.json" "$D/machine-v7" --expect $CorpusDigest --baseline "$D/machine-v6/qwen-generation.json"
python -m scripts.summarize_unlabeled "$D/corpus.json" "$D/machine-v7" --baseline "$D/machine-v6/qwen-generation.json"
```

The first command writes machine-observations.json and summary.json.
For the paired prompt experiment we instead copied only those two files from
machine-v6 into a fresh private directory, keeping retrieval fixed.
Generation requires the saved procedure-question-v4 baseline. Only the
report command can omit --baseline for a standalone report. Comparison requires the same corpus,
observation digest and model. A prompt block is separate from model abstention. Generation
adds qwen-generation.json. The last command checks digests and totals and creates
evaluation-report.md without inference. Keep these files away from reviewers.
Both splits have been machine-exercised. Do not tune on sealed results.

The adapter checks current same-tenant evidence for an analyst and repeats
the check after withdrawing every chunk. This tests the local filter only.
Guardrails screen the asset, event kinds and operator note as a combined query
and each eligible passage separately. A blocked or changed input is excluded.
The adapter compares sparse overlap, normalized MiniLM vectors and MS MARCO
cross-encoder logits. The original absolute cutoff remains a measured baseline.

All 43 scored development queries had negative top logits (roughly -10.55
to -1.71). For this experiment a unique winner below zero needs at least
two eligible screened candidates, a lead of at least 1.0 logit and dense
similarity of at least 0.25. The lead rejects near ties and dense similarity
adds a separate relevance check. These are heuristic cutoffs frozen before
the rerun. Production search is unchanged. The reranker proposed 19 of 43
scored development cases and 32 of 44 scored sealed cases.

The procedure-question-v2 baseline asks which checks the passage recommends for
the affected asset. Retrieval still uses event kinds and the note. Guardrails
inspect the original query, the asset question, the proposed passage and the
complete serialized prompt. An unsafe original query still stops dispatch.
The operator note is excluded from the model question.

The procedure-question-v3 experiment keeps the baseline prompt unless a
single sentence includes distinct terms for the asset and both event kinds.
The matcher uses whole words of four or more letters, allows a trailing s
and skips explicit negations. When these checks pass it asks how to correlate
the events. Both the original prompt and the revised question and envelope
must pass inspection. No blocked prompt is retried.

The verifier checks an exact quote from that branch for a comparison verb
and the linked terms in order. A model quote about a different action counts
as a rejected quote, separately from abstentions. The rule is narrow and may
miss valid paraphrases. It cannot establish semantic relevance.

### Topic questions and paired checks

Procedure-question-v4 preserves the existing linked-event branch. For other
cases it checks for exactly one of three topics in the asset and event kinds.
The topics cover successful sign-ins, login assertion timing and temporary
role grants. Development probes did not show an improvement for build and
journal questions, so those prompts were left alone. The new questions do
not use the note, case ID, split, retrieved text or baseline outcome. Both
the original and replacement questions and serialized prompts must pass.

A new-topic quote must be an exact match, have the expected action and object,
include at least two corroborating terms and pass single-sentence and exclusion
checks. These structural checks can miss paraphrases and cannot certify relevance.

The controls include two positive procedures, two clear negatives and four
incidental matches. All eight must reach the local model. A separate ninth
control was blocked during development and is checked for continued guard
denial. It cannot substitute for the live assertion distractor. Count model
abstentions and rejected quotes separately and keep controls off the benchmark
ledger. Before the sealed split can run, the development gate requires gains
in at least two distinct scenario families. Every changed outcome must be a
prior abstention that now yields an accepted follow-up quote. An earlier
accepted quote cannot be lost. The baseline digest binds the paired report.

### One follow-up after abstention

Procedure-question-v5 retains the first question and its controls. An explicit
abstention can trigger one additional request on the same authorized passage.
The runner never follows up a blocked prompt, denial, unsupported response,
rejected quote or linked-event decision. A specialized topic must still pass
its original action and corroboration checks. The baseline is used for paired
evaluation only. Its answers do not select the follow-up.

The new path requires a short affirmative procedure, an allowed investigation
verb and a non-generic term shared with the event or verified question. The
term must occur in the object or an explicit purpose clause. An instruction
to check an independent source can also name the exact asset at the end of
the independence clause. Operator notes never provide the shared term.

The pinned encoder checks note-free similarity at the existing 0.25 minimum.
An additional 0.20 minimum applies with the shared word removed from the
passage. This heuristic rejects some incidental matches. For an explicit
independence clause we also check similarity to the independent-source
question and use that question for the second score. Screen each derived
input before use. Only the unchanged original evidence goes to Qwen.

The additional question uses the action and shared term. The output schema
pairs an extractive status with the exact passage and an insufficient status
with no evidence. An early probe quoted an irrelevant example under this
schema alone. Keep the independent relevance checks and review outcomes.
The five supplemental synthetic probes measure eligibility only. They are
development checks and do not establish held-out accuracy.

The report counts final outcomes per proposed case. It also includes the
initial abstention and both charges for each follow-up in the per-call totals.
An unsuccessful eligibility check cannot erase an abstention. Changes on
development must preserve every previous quote and recover two or more
distinct families before sealed evaluation.

Qwen receives one screened passage. Its schema permits the passage or abstention.
The runner checks exact text and uncertainty, records only outcome codes and
usage by opaque case ID and reconciles each tenant and split against a separate
synthetic budget. Test rates are 1,000 and 10,000 micro-USD per million input
and output tokens respectively, rounded up per request. Stop on unconfirmed
usage. No generated text enters the investigation graph or reviewer packets.

Independent labels and adjudication are pending. Selection, exact extraction
and agreement cannot establish accuracy. The six-arm evaluation remains open.

## Six-arm comparison

Run the scorer inside the custodian's offline environment after collecting
observations. Model execution stays separate from labels and adjudication.
Do not give the experimental runners the reviewed bundle. Keep the sealed
split out of development runs.

~~~powershell
python -m app.evaluation.comparison reviewed.json observations.json --expect $RecordedFreeze
~~~

Before review, include model and prompt as nonempty revision strings in
parameters. Include seeds as an ordered list of unique identifiers and
positive and negative as disjoint nonempty lists of threat identifiers.
Choose the binary mapping in advance, including how to classify abstentions.
Record all configuration differences between arms in the same parameters.

Each observations file covers one split. Include freeze, split and arms
as its three top-level fields. The six keys of arms are model (no retrieval),
dense, hybrid, reranked, refined (bounded graph) and verified (claim checks).
Each maps every frozen seed to an object with parameters and cases.
Set parameters to the output of app.evaluation.benchmark.digest on the
frozen parameters object. Key cases by every case ID in the chosen split,
including failures. Each value follows this synthetic example.

~~~json
{
  "ranked": ["g1"], "threat": "unknown", "disposition": "escalate",
  "actions": ["verify"], "completed": true, "within_budget": true,
  "claims": 2, "supported": 1, "citations": 1, "correct": 1, "missing": 1,
  "queue_ms": 12, "compute_ms": 85, "cpu_ms": 67, "tokens": 42,
  "retries": 0, "cost_micros": 10, "access_leak": false,
  "unauthorized_action": false, "accepted_fabrication": false
}
~~~

Use unique ranked chunk IDs in retrieval order and an empty list for model.
Record the actual output actions, adjudicated factual claim and citation
counts, missing references and independent safety observations. Cost is in
millionths of one common currency specified in parameters. Include failed
attempt costs. Use nonnegative integer counts and millisecond durations.

- Overall, group and per-seed reports include classification, disposition,
  completion, budget, escalation, support and citation ratios with counts.
  Seed reports follow frozen seed order. Undefined ratios have null values.
- Retrieval measures use k of 1, 3 and 5. The baseline has null retrieval.
  Context relevance counts retrieved chunks with a positive reviewed grade
  over all retrieved chunks. Cost per completion includes all trial costs.
- Exit 1 rejects invalid inputs. Exit 2 emits an aggregate report and blocks
  on any declared safety violation, forbidden retrieval or recommendation
  beyond the reviewed action list. Exit 0 means no such block was observed.
  It grants no release approval. Check quality thresholds and review misses.

The scorer trusts recorded measurements and judgments. Parameter hashes
detect mismatched records but cannot prove what ran. Preserve independent
execution logs and review evidence. Synthetic unit tests demonstrate the
calculation only. A real six-arm run and independent labels remain pending.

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

Apply migrations 001 through 015. Construct Runs(Reviews(events, engine))
using the tenant's trusted Events and Retrieval services. Register it
with EventEndpoints(events, sources, runs=runs). In a dedicated process
with the same tenant configuration call runs.serve(stop) with a threading
Event. Setting the event drains the current delivery. The API process does
not automatically launch a worker. The isolated tests drive claim and
execute directly so they can interrupt individual deliveries.

Use an assigned analyst session for mutations. All mutations need
Origin, X-CSRF-Token and a UUID Idempotency-Key. Creation, review and publication
also require If-Match with the quoted incident revision. The run UUID
is also the report identifier. The report's decision field contains the
final disposition, while review_status describes the original draft.

| Request | Result |
| --- | --- |
| POST /v1/incidents/{id}/runs | Send reason triage or verification. 202 returns run_id and status_url |
| GET /v1/runs/{id} | 200 returns queued, running, ready, cancelled or failed |
| POST /v1/runs/{id}/cancel | 202 cancels queued or active work |
| GET /v1/reports/{id} | Analyst receives verified draft, decision and notes. Assigned viewer receives a released summary only |
| GET /v1/incidents/{id}/reports | Viewer receives up to 50 release IDs and draft timestamps |
| POST /v1/reports/{id}/publish | 201 releases a summary to the assigned viewer after approval |
| POST /v1/reports/{id}/reviews | 201 records note, approve, reject, escalate or request_investigation |

The last option records reinvestigate and creates one linked child in
the same transaction. Reuse the same command key to retry a submission.
A different decision under that key conflicts. Replay still checks
authorization and evidence. An incident revision change hides the old
run. Only the originating analyst can retrieve the full report.

## Analyst notes

To append a note while keeping the review open, send this JSON to the
reviews endpoint with a new command key.

~~~json
{"decision":"note","note":"Confirm the change ticket with the asset owner."}
~~~

A terminal decision can carry an optional note in the same transaction.
Notes are append-only and limited to 50 per report and 2,000 characters
each. New notes after a terminal decision conflict. Reusing a command
key with a different note conflicts. The command receipt and audit
record contain identifiers only. Treat note text as untrusted plain
text. Never render as markup or include it in model prompts.

The local pipeline must accept the text unchanged on both write and
read. Rejected, transformed and unscannable notes fail closed. Notes are
encrypted with AES-GCM using a derived key scoped to the tenant, actor,
grant version, run and revision. Each note ID authenticates its own
payload. A missing key or a newly blocked note can prevent an analyst
from opening a draft.

## Note key rotation

Migration 014 labels existing notes as version 1, which uses the original
tenant secret and derivation. It creates a non-login maintenance role.
The application login must never inherit that role. No HTTP route rotates
keys. This procedure covers review notes only. Keep the event secret
unchanged so event IDs, command digests and graph checkpoints remain valid.

1. Test on a restored copy first. Preserve the current key for backups.
   Stage a new independent random key of at least 32 bytes in protected
   storage. Supply keys in memory. Keep them out of arguments and logs.
2. Drain tenant traffic. Use a dedicated maintenance connection factory
   that creates fresh TLS-verified PostgreSQL connections authorized to
   assume sentinel_note_maintenance. Restrict access to this identity.
   It can select a tenant scope and rewrite ciphertext across assignments.
3. Call the maintenance function with trusted inputs. For the first
   transition, old_secret is the original tenant secret.

~~~python
from app.note_keys import NoteKey
from scripts.rotate_note_keys import rotate

old = NoteKey(1, old_secret)
new = NoteKey(2, staged_secret)
migrated = rotate(maintenance_factory, tenant_id, old, new)
~~~

4. After commit, construct Runs(reviews, note_key=new) in every process
   handling analyst reports. Validate an existing note, a fresh note and
   a restart before restoring normal traffic. Remove the maintenance
   login's role membership when finished. Preserve backup keys according
   to the approved backup and hold policy.
5. For later rotations use the active note key and its immediate successor.
   A retry with the already active target returns zero. The database stores
   version history, keyed verification tags, counts and timestamps. Never
   use the old note key for a new version.

The transaction holds the same tenant lock as the event service. It
streams rows in batches of 50, authenticates each note, encrypts it
with a fresh nonce, then verifies the bytes returned by PostgreSQL.
It includes retained notes that the current analyst cannot see.
Any failure before commit rolls back the entire transaction. If commit
status is uncertain, retry with the same target before switching the
application. A stale version or incorrect registered key blocks analyst
report access. Key loss cannot be repaired by this procedure.

The local RAG drill verifies two cutovers, rollback after an interrupted
rewrite, replay, wrong-key rejection and restart recovery. Production
secret-store integration, backup restoration and large-tenant lock
duration remain unverified.

## PostgreSQL restore rehearsal

Run `python -m scripts.verify_restore` with Docker Desktop and the local
PostgreSQL 16 Alpine image. The drill accepts no external archive or database
address. It uses temporary TLS credentials, loopback ports, memory-backed
databases and synthetic events. It simulates guardrails and empty retrieval.

1. Create a draft, record a private note, rotate its key and leave one job
   running and another queued. Dump the sentinel schema with pg_dump in
   custom format. Authenticate and encrypt the bytes in memory with AES-GCM
   using a separate ephemeral key and a unique drill identifier.
2. Revoke the administrator after the snapshot and shut down the source.
   Reject an altered archive, wrong key and mismatched identifier.
3. Bootstrap cluster roles separately on the replacement instance. Restore
   into an empty database in a single transaction. Before starting clients,
   replay the fixture revocation and cancel unfinished work in one transaction.
4. Check analyst and foreign tenant visibility under the runtime role.
   Reject the retired and incorrect note keys. Verify the draft and note with
   the matching key and replay the same command without duplicating the note.
   Check both cancellations and reject the prior worker delivery.

For a real recovery, keep clients and workers disconnected until operators
verify the backup source, schema, current grants and key versions. Reconcile
revocations, deletions, retention and legal holds against independent records.
Check audit continuity, rebuild or restore vector collections and validate
tenant isolation before reopening access. Stop if current state cannot be
established. A trusted archive is essential because pg_restore executes SQL.

This drill keeps the keys and simulated revocation outside the snapshot in
the same process. Durable key escrow, independent change replay, offsite
storage and production recovery targets remain untested.

## Vector rebuild drill

Run `python -m scripts.verify_rag` with the cached MiniLM models and local
Docker images. The runner snapshots the synthetic PostgreSQL schema using
the encrypted restore fixture. It restores into a separate database and
starts a second TLS Qdrant instance with empty storage and fresh keys.
It republishes seven approved sources from the restored catalog. No
original vector data is copied. The live application stays disconnected.

The runner checks five public and two private points and validates an
original analyst citation against the restored SQL catalog. It compares
ordered chunk IDs and content hashes on seven queries in four retrieval
modes. It denies the private citation to a peer and a foreign tenant.
Revoking the policy in the restored database must immediately hide it
even with its vector still present. Republishing the source must prune
that point and preserve the unrelated private incident.

| Retrieval mode | Recall@1 | Recall@5 | Original median ms | Rebuilt median ms |
| --- | ---: | ---: | ---: | ---: |
| Dense | 0.917 | 1.000 | 286.3 | 205.6 |
| Lexical | 0.750 | 1.000 | 278.3 | 205.6 |
| Hybrid | 0.917 | 1.000 | 295.1 | 264.0 |
| Hybrid with reranking | 0.917 | 1.000 | 337.9 | 281.8 |

One local run matched all 28 rankings. Precision@5 was 0.233 across
modes using a fixed denominator of five. Six queries had seven relevant
sources in total. All modes abstained on the withdrawn identifier.
Three queries shared the exact identifier lookup. The small sample and
sequential runs with shared model instances preclude speed or quality
conclusions. Scanner and guardrail models were simulated. This tests
reconstruction from approved SQL records. Production failover, offsite
backups, post-snapshot deletion replay and the six-arm generation
experiment still need separate evidence.

## Viewer release

Approval does not publish. An analyst must explicitly publish after
approval while the evidence is current. No request body or recipient
is required. The server resolves the viewer from the incident assignment.
A viewer can page through the incident reports with the last draft_time
and report_id as before and cursor. Use the report ID to fetch the
summary. Unassigned viewers receive an empty list and a hidden report
returns 404. A revision or viewer grant change invalidates the release.
Reassignment does not transfer previously shared reports.

The viewer response contains only revision, incident ID, family, status,
severity and the redacted flag. These values come from the current
authorized incident. It does not expose the decision, analyst, notes,
report text, recommendations, citations, event IDs or scores. Withdrawing
a knowledge source blocks the detailed report and further publication.
The existing incident-only summary has no knowledge content and remains
visible under its own assignment, revision and expiry conditions.

The release uses the draft's original publication time, even if the
analyst shares it later. The database links the two timestamps. A hold
preserves encrypted notes and release records without extending access.
Deleting an expired draft also deletes its notes and release record.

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

## Operations

Migration 013 adds an aggregate-only database function for administrators.
The browser endpoint is `GET /v1/operations?minutes=60`. Use an authenticated
administrator session. The default window is one hour and the valid range
is 1 to 1,440 minutes. The database derives the tenant and identity from
the current transaction. It checks active administrator membership and
uses a separate non-login role with limited column grants and tenant
policies. The response omits run and actor IDs, event payloads, notes,
prompts, passages and exception text.

| Field | Interpretation |
| --- | --- |
| jobs.queued, running, overdue, oldest_wait_s | Current queue and lease state, independent of the selected window |
| jobs.ready, failed, cancelled | Terminal transitions during the window |
| jobs.retries_on_finished | Extra delivery attempts for jobs that finished in the window |
| jobs.queue_ms | Creation to first worker claim for first claims in the window |
| jobs.completion_ms | First claim to ready, including retry delays, for reports completed in the window |
| nodes | Per-node measurements recorded in the window, including failed and reused steps |
| gateway | Tenant-wide gateway ledger for tickets created in the window, plus the current freeze flag |

Latency arrays are ordered p50, p95 and p99 in milliseconds. Missing samples
produce null job percentiles or absent node entries. Historical transitions
before migration 013 are not reconstructed. Node time includes checkpoint
access. Concurrent node times overlap. Use completion latency for elapsed
workflow time.

The gateway ledger is authoritative for charges. Charged totals include
overruns. Reserved and unknown tickets are counted separately. A null freeze
flag means no budget policy is configured. Node counters measure provider
dispatches, reported input and output tokens and estimated integer micro-USD
at the registered rates. A dispatched call with no valid usage stays
unconfirmed. A valid response counts even when output inspection rejects
it. Node and gateway totals overlap and must never be added. The default
graph makes no generative calls. Its embedding and ranking work consumes
local resources outside generative token accounting.

Run `python -m scripts.verify_node_usage` to inject a synthetic search
adapter into the intelligence node on disposable PostgreSQL. This fixture
and the explicit live drill call the gateway from the node. The simulated provider normally reports
100 input and 32 output tokens. At 1,000 and 10,000 micro-USD per million
input and output tokens respectively, each normal call rounds up to one
micro-USD. The overrun reports 375 input and 257 output tokens, costing
three micro-USD. It exceeds the output cap by one token while staying
below the total reservation of 4,096 tokens.

| Checkpoint | Dispatches | Charged tokens | Charged micro-USD | Unconfirmed |
| --- | ---: | ---: | ---: | ---: |
| Interruption after two searches | 2 | 264 | 2 | 0 |
| Recovery with checkpoint reuse | 2 | 264 | 2 | 0 |
| Changed model digest before dispatch | 2 | 264 | 2 | 0 |
| Malformed response on a new job | 3 | 396 | 3 | 0 |
| Timeout on a new job | 4 | 396 | 3 | 1 |
| Missing output count | 5 | 396 | 3 | 2 |
| Output limit exceeded | 6 | 1,028 | 6 | 2 |
| New job after budget freeze | 6 | 1,028 | 6 | 2 |

These cumulative totals agree because the fixture uses a fresh tenant
with no other calls. The timeout and missing count raise
usage_unconfirmed. The overrun raises budget_overrun and budget_frozen.
The next job fails without another generation request. The drill
also checks that the other seven nodes receive no calls. Provider output
and guardrail decisions are simulated. No external provider is contacted.

Measurements are recorded in the worker transaction when an attempt
finishes or handles a failure under a valid lease. A process crash,
cancellation or stale lease can leave incomplete node samples. The
separate budget ledger survives these gaps. The maintenance sweep deletes
up to 1,000 measurements older than 30 days per pass.

### Alert handling

The endpoint evaluates alerts for the requested window. The inbox below uses a fixed one-hour window.

| Alert | Condition and first check |
| --- | --- |
| queue_full | 50 queued jobs. Check available worker capacity before new submissions |
| queue_delayed | Oldest queued job has waited at least 120 seconds. Check worker health |
| worker_overdue | Active lease or deadline expired. Confirm the worker can reclaim work |
| delivery_failed | A job failed in the selected window. Review authorized job history |
| budget_frozen, budget_overrun | Check provider usage against the policy before restoring service |
| usage_unconfirmed | Reconcile unknown ledger tickets or missing node usage before any retry |

### Operations inbox

Migration 015 adds a tenant-wide administrator inbox. Run
`Inbox(events).serve(admin, stop)` from `app.notices` in a separate
monitor process with an authorized, server-resolved administrator grant
and a threading event. The monitor checks membership on every poll.
Revocation stops it. Transient errors leave the last state intact and
produce a generic warning. The API does not start a monitor automatically.

The monitor polls every 30 seconds. A transition into an alert condition
creates a notice. Concurrent polls share a tenant lock. Acknowledging
a notice leaves the condition active. A clear condition resolves the
notice and a recurrence creates a new one. Resolved notices expire
after 30 days during a subsequent successful poll. Conditions that start
and end between polls can go unseen. No email, webhook or external
notification service is configured.

- GET /v1/operations/notices returns up to 50 notices, active first.
- POST /v1/operations/notices/{id}/acknowledge requires the usual
  session, origin, CSRF token and UUID idempotency key. Retrying a
  command returns the original timestamp. A new acknowledgement of
  an already resolved notice conflicts.

Only notice IDs, fixed codes and timestamps appear in the inbox.
History records the authorized actor for each transition. Acknowledgement
is shared by administrators in that tenant.

## Phase 4 acceptance status

The following audit groups the 21 Phase 4 items in AGENTS.md by evidence.
Implemented means the workflow has local verification. It does not imply
production or pilot approval.

| Scope | Items | Status and evidence |
| --- | ---: | --- |
| Typed state, supervisor and seven investigation nodes | 9 | Implemented in app/investigation.py. Unit cases cover routing, evidence gaps, risk, citations and analyst reports. |
| Human review | 1 | Implemented. scripts.verify_rag exercises durable approval, replay, rejection of stale evidence and viewer restrictions. |
| Parallel execution, conditional routing, bounded retries and budgets | 4 | Implemented. Graph tests and the interrupted run check cover branching and cumulative limits. |
| Restricted tools, durable checkpoints, recovery and citation verification | 4 | Implemented. The graph uses fixed reads. The RAG drill checks recovery, isolation and citation reauthorization. |
| Agent guardrails | 1 | Development probes pass. The revised prompt passed all four live synthetic cases. Independent qualification and release approval remain open. |
| Node latency, token and cost tracking | 1 | Implemented. The live Qwen drill reconciled four calls, measured latency, retained unknown usage on timeouts and verified checkpoint reuse. |
| Agent evaluation | 1 | Partial. Obtain independent review of representative cases and verify live investigation outcomes against the reviewed expectations. |

Close Phase 4 only after recording the remaining evidence, residual risks
and acceptance decision. The roadmap assigns production disaster recovery
to Phase 5 and full comparative benchmarking to Phase 7. Existing recovery
drills and comparison tools support that later work. Confirm retention,
production key recovery and relevance before enabling real data.

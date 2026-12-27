# Phase 4 approval and independent review

The owner requested a scoped synthetic test. Broader deployment and
independent human review remain pending. The four-case live drill uses a single disposable tenant. The
[unlabeled benchmark](phase-4-investigations.md#unlabeled-evaluation) uses
separate temporary grants and budgets per synthetic tenant and split.
Both splits have now been exercised by machines. The procedure question
belongs to the private machine experiment only. It does not replace the
review-v2 trial prompt, manifest or receipt. Keep the private development
control file separate from the reviewer packets. Withhold machine outputs
from reviewers and disclose this exposure when reporting final results.

## Preparation status

The staged Qwen file, publisher card and license are outside the checkout.
The 1,117,320,736-byte GGUF passed the pre-import check and was imported
as sentinel-qwen25:1.5b-q4km. See [live results](phase-4-investigations.md#live-qwen-qualification). The private corpus contains 60
families with two tenant variants each, 60 development and 60 sealed
cases. The custodian has two randomized packets with blank labels, a
private manifest and a receipt. Review case realism, group assignments,
near duplicates and parameters before distribution. Any corpus change
requires fresh packets. The AI-authored scenarios and the guardrail
development probes are separate from independent human evidence.

## Review handoff for trial-safety-v4

Use review-v2 only. The custodian verified that the 120 case inputs
match v1 and regenerated the manifest, aliases and packets for the new
prompt digest. Preserve the v2 receipt separately. Confirm case quality,
scope, conflicts of interest and the rubric before issuing. Assign two
independent analysts to label all 120 cases each. Give each person only
their own ZIP via an authorized private channel. The ZIPs contain the
guide and a blank ballot. They are not encrypted.

Keep corpus, manifest, both returns, receipt and identity log private.
Validate both returns and collect against the saved receipt. If collection
returns 2, give the disputed-only export to a third independent reviewer.
Recollect against the original ballots and preserve the final freeze digest
with the signed record. The local Custodian.md includes the commands.
Do not use development outcomes as labels or mix packet versions.

## Local model

1. Ask the person accountable for the deployment to define permitted use,
   data classes and distribution plans. For a personal project this can be
   the project owner. For an organization use its security and licensing
   process. Resolve unclear rights with the appropriate legal reviewer.
2. Consider the [official Qwen2.5 1.5B Instruct GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/tree/91cad51170dc346986eccefdc2dd33a9da36ead9).
   Record the [license](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/91cad51170dc346986eccefdc2dd33a9da36ead9/LICENSE),
   revision, model card, intended use and any notice obligations.
   This is a small candidate for a CPU trial. Its suitability is unknown.
   The installed distilled candidate has [unresolved dataset terms](phase-4-investigations.md#publisher-records).
3. After source review, stage the exact file from that pinned revision in
   a trusted directory outside the repository. Verify it before importing.
   The expected size is 1,117,320,736 bytes. The verifier checks the GGUF
   signature, length and SHA-256 without loading tensors or calling Ollama.

~~~powershell
python -m scripts.verify_gguf "$Staging/qwen2.5-1.5b-instruct-q4_k_m.gguf" --source qwen25-q4
~~~

4. Stop on any mismatch. In an isolated, local-only Ollama environment,
   import the verified file with a reviewed Modelfile using a local FROM
   path. Record the exact tag, template, parameters and Ollama version.
   Review the generated manifest and its layers before recording its
   SHA-256 separately. The file hash and manifest hash are different.
   Set the two variables below from the trusted deployment record.

~~~powershell
python -m scripts.verify_local_model $ModelTag --expect $ManifestDigest --source qwen25-q4 --runtime
python -m scripts.verify_trial_safety
python -m scripts.verify_detector_separation
~~~

5. File identity alone grants no approval. Resolve classifier misses and
   false positives against independent data. Require an explicit decision
   for synthetic testing and record the scope below. Use only the guarded
   gateway with one authorized tenant. Verify the raw JSON response schema,
   tokenizer limits, no truncation, evidence fidelity, abstention, denial,
   retries, node usage, ledger settlement and unknown usage on failure.
   Compare with the [accounting drill](phase-4-investigations.md#local-provider-adapter).
   Keep evidence of live runs separate from simulated results.

### Decision record to keep outside Git

- Responsible owner, date, permitted purpose, data scope and expiry
- Publisher, immutable revision, file hash, license review and obligations
- Runtime version, local tag, trusted manifest hash and isolation checks
- Classifier versions, test report, residual risk and guardrail decision
- Approved rates, tenant, token limits and measured accounting results
- Decision for synthetic tests, separate release decision and sign-off

Reassess when the approved artifacts, configuration or scope change.

## Independent labels

1. Recruit two analysts familiar with incident triage, such as a SOC
   practitioner and a security engineer or faculty member. Select people
   who did not author the expected answers. Arrange a third authorized
   reviewer for disagreements. Keep the identity log private.
2. Have a custodian prepare 120 distinct synthetic cases using the
   [input schema](phase-4-investigations.md#prepare-inputs). Allocate ten
   per group to development and ten to sealed for each of six groups.
   Separate related families across splits by keeping each family wholly
   in one split. Include a multi-tenant family in each split. Check for
   near duplicates and accidental disclosures. Do not recycle exposed
   development examples into the sealed set. Freeze the model, prompt,
   retrieval settings, budgets and seeds before issuing the corpus.
3. Agree on a written rubric using separate practice cases. Review each
   case independently. Record supporting event IDs, allowed chunks graded
   1 (context), 2 (supporting) or 3 (direct evidence), forbidden chunks,
   exact supporting spans, threat, disposition and actions. Use the same
   vocabulary across reviewers. Do not show model answers or peer votes.
4. Follow the [packet commands](phase-4-investigations.md#independent-review-packets)
   in protected storage outside Git. Validate the corpus, issue separate
   files and retain the private manifest and digest. Collect completed
   files and use [blind adjudication](phase-4-investigations.md#blind-adjudication)
   if collection exits 2. Record the final freeze digest with the signed
   review log. Verify the frozen file before scoring.

~~~powershell
python -m app.evaluation.benchmark reviewed.json --expect $RecordedFreeze
~~~

5. Keep sealed labels away from developers and trial runners. Have the
   custodian compare authorized observations with the frozen labels.
   Record failures and the final acceptance decision. Automated schema
   checks cannot verify reviewer independence.

### Suggested invitation

Would you independently label 120 synthetic incident cases for a security
investigation benchmark? You would review evidence and recommended actions
without seeing another reviewer's labels or model predictions. Please
confirm relevant experience, availability and any involvement in writing
the cases. We will arrange private access and agree on a rubric first.

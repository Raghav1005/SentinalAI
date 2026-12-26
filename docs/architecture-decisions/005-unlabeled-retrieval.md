# 005 - Evaluate relative ranking before independent labeling

## Scope

This decision applies only to the offline synthetic Phase 4 benchmark.
It introduces no API, production route or change to deployed access controls.

## Decision

Retain the original absolute cutoff as a baseline. When it rejects a set
of candidates, consider the leading passage only with a one-logit margin
and dense similarity of at least 0.25. Development probes found negative
top logits throughout. Relative ranking preserves a way to compare them
without accepting a lone weak candidate. Both cutoffs are experimental.

Run extractive Qwen generation only after current tenant scope and prompt
checks. Verify exact quotes and reconcile usage against disposable budgets.
Keep observations separate from human labels. Never infer relevance from a
model agreeing with its own input.

## Consequences

The fallback may still choose irrelevant passages or reject relevant ones.
Independent evaluation remains necessary before changing production search.
The sealed split has machine exposure and must stay outside further tuning.
See the [procedure](../phase-4-investigations.md#unlabeled-evaluation).

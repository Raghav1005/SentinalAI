"""Summarize saved machine observations without rerunning the models."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path

from app.evaluation.benchmark import SPLITS, check, digest, prepare, read_json
from scripts.evaluate_unlabeled import VERSION

METHODS = ("lexical", "dense", "reranked")


def consistency(cases, rows):
    families = defaultdict(list)
    for key, case in cases.items():
        families[case["family"]].append(key)
    totals = {method: Counter() for method in METHODS}
    for keys in families.values():
        check(len(keys) == 2 and len({cases[k]["tenant"] for k in keys}) == 2, "tenant_pair")
        for method in METHODS:
            selected = []
            for k in keys:
                choice = rows[k].get("choices", {}).get(method)
                if choice is not None:
                    data = cases[k]["input"]
                    scope = data["context"]["scope"][choice]
                    check(scope["tenant"] == cases[k]["tenant"] and scope["state"] == "current", "choice")
                    selected.append(data["chunks"][choice])
            if len(selected) == 2:
                totals[method]["same" if selected[0] == selected[1] else "different"] += 1
            else:
                totals[method]["one" if selected else "neither"] += 1
    return totals


def generation_totals(cases, rows, generated):
    totals = Counter()
    for key in cases:
        result = generated[key]
        proposed = rows[key].get("choices", {}).get("reranked") is not None
        outcome = result["outcome"]
        check(proposed == (outcome != "no_proposal"), "proposal")
        totals[outcome] += 1
        if outcome in ("no_proposal", "prompt_blocked"):
            check(set(result) == {"outcome"}, "unexpected_usage")
            continue
        check(outcome in ("abstained", "quoted", "unsupported", "gateway_denied", "rejected_quote"), "outcome")
        attempts = [result]
        if "initial" in result:
            initial = result["initial"]
            check(initial["outcome"] == "abstained" and
                  set(initial) == {"inputs", "outputs", "test_micro_usd", "outcome"}, "first_attempt")
            attempts.append(initial)
            totals["followups"] += 1
        if "followup_blocked" in result:
            check(len(attempts) == 1 and outcome == "abstained" and result["followup_blocked"] is True,
                  "blocked_followup")
            totals["followup_blocked"] += 1
        for attempt in attempts:
            i, o = attempt["inputs"], attempt["outputs"]
            check(type(i) is type(o) is int and i > 0 and o > 0 and
                  attempt["test_micro_usd"] == (i + 10*o + 999)//1000, "cost")
            totals.update(calls=1, inputs=i, outputs=o, test_micro_usd=attempt["test_micro_usd"])
    return totals


def comparison(cases, rows, baseline, current):
    previous = generation_totals(cases, rows, baseline)
    latest = generation_totals(cases, rows, current)
    gains = [k for k in cases if baseline[k]["outcome"] == "abstained" and current[k]["outcome"] == "quoted"]
    new = len(gains)
    families = len({cases[k]["family"] for k in gains})
    lost = sum(baseline[k]["outcome"] == "quoted" and current[k]["outcome"] == "abstained" for k in cases)
    return [f"Prior run had {previous['abstained']} abstentions in {previous['calls'] - previous['followups']} cases. "
            f"Current run had {latest['abstained']} in {latest['calls'] - latest['followups']}. "
            f"{new} changed from abstention to quote across {families} distinct scenarios. "
            f"{lost} changed from quote to abstention.", ""]


def report(corpus, summary, observations, generation=None, baseline=None):
    fingerprint = prepare(corpus)["corpus"]
    rows = observations["rows"]
    check(summary["corpus"] == observations["corpus"] == fingerprint and
          summary["version"] == observations["version"] == VERSION and
          summary["observations_sha256"] == digest(rows) and
          rows.keys() == corpus["cases"].keys(), "binding")
    if generation is not None:
        from scripts.verify_qwen_live import PIN
        check(generation["version"] == VERSION and generation["model"] == PIN and
              generation["corpus"] == fingerprint and generation["ledger_reconciled"] is True and
              generation["observations_sha256"] == digest(rows) and generation["rows"].keys() == rows.keys(),
              "generation_binding")
    lines = ["# Phase 4 machine evaluation", "", "Independent human review is pending. "
             "Coverage and exact quotes do not establish relevance or accuracy.", "",
             "A pair consists of two tenant variants of one scenario. Same and different compare "
             "selected text exactly. One and neither count variants with a selection. "
             "The fallback requires two candidates, a lead of at least one logit and dense similarity of at least 0.25.", ""]
    if generation is not None and "prompt_version" in generation:
        from scripts.generate_unlabeled import PROMPT_VERSION
        controls = generation["controls"]
        version = generation["prompt_version"]
        check(version in ("procedure-question-v2", "procedure-question-v3", "procedure-question-v4", PROMPT_VERSION), "prompt_version")
        expected = {"procedure-question-v2": 4, "procedure-question-v3": 5, "procedure-question-v4": 8, PROMPT_VERSION: 8}[version]
        blocked = int(version in ("procedure-question-v4", PROMPT_VERSION))
        check(controls.get("prompt_blocked", 0) == blocked and
              controls["calls"] == expected and controls["quoted"] == 2 and
              controls["abstained"] + controls.get("rejected_quote", 0) == expected-2 and
              controls.get("rejected_quote", 0) <= expected-4, "control_counts")
        lines.extend([f"Prompt {version} passed {expected} live controls. Additional blocked controls {blocked}. "
                      f"The verifier rejected {controls.get('rejected_quote', 0)} control quotes. Their "
                      f"{controls['inputs']} input and {controls['outputs']} output tokens "
                      f"({controls['test_micro_usd']} test micro-USD) are separate from benchmark totals.", ""])
    if baseline is not None:
        check(generation is not None and "prompt_version" in generation and
              ((generation["prompt_version"] == "procedure-question-v2" and "prompt_version" not in baseline)
               or (generation["prompt_version"] in ("procedure-question-v3", "procedure-question-v4", PROMPT_VERSION) and
                   baseline.get("prompt_version") == {
                       "procedure-question-v3": "procedure-question-v2", "procedure-question-v4": "procedure-question-v3",
                       PROMPT_VERSION: "procedure-question-v4"
                   }[generation["prompt_version"]] and
                   generation["baseline_sha256"] == digest(baseline))), "baseline")
        report(corpus, summary, observations, baseline)
    overall = Counter()
    for split in (*SPLITS, "combined"):
        cases = {k: c for k, c in corpus["cases"].items() if split == "combined" or c["split"] == split}
        t = Counter()
        for k in cases:
            t.update(rows[k]["counts"])
        if split != "combined":
            check(t == Counter(summary["splits"][split]["totals"]), "totals")
            overall.update(t)
        else:
            check(t == overall, "combined")
        pairs = consistency(cases, rows)
        lines.extend([f"## {split.title()}", "",
                      f"{t['cases']} cases, {t['query_blocked']} queries and {t['chunk_blocked']} eligible "
                      f"chunks blocked or changed. {t['scored']} queries scored against {t['pairs']} chunks.",
                      "", f"Excluded {t['foreign']} foreign and {t['withdrawn']} withdrawn chunks. "
                      f"All {t['revocation_checks']} complete withdrawal checks passed.", "",
                      "| Method | Selected | No selection | Same | Different | One | Neither |",
                      "|---|---:|---:|---:|---:|---:|---:|"])
        for method, p in pairs.items():
            lines.append(f"| {method} | {t[method]} | {len(cases)-t[method]} | {p['same']} | "
                         f"{p['different']} | {p['one']} | {p['neither']} |")
        lines.append("")
        for a, b in (("lexical", "dense"), ("dense", "reranked"), ("lexical", "reranked")):
            choices = [rows[k].get("choices", {}) for k in cases]
            joint = [c for c in choices if c.get(a) and c.get(b)]
            same = sum(c[a] == c[b] for c in joint)
            detail = f"same chunk in {same} of {len(joint)} joint selections" if joint else "no joint selections"
            lines.append(f"- {a} and {b} had {detail}.")
        lines.extend(["", f"The original absolute cutoff selected {t['absolute_selected']} passages.", ""])
        if generation is not None:
            g = generation_totals(cases, rows, generation["rows"])
            if split != "combined":
                check(g == Counter(generation["splits"][split]), "generation_totals")
            lines.extend([f"Qwen received {g['calls']} requests including {g['followups']} follow-ups. "
                          f"{g['followup_blocked']} follow-ups were blocked. {g['no_proposal']} cases had no proposal "
                          f"and {g['prompt_blocked']} failed prompt screening.", "",
                          f"- Accepted quotes {g['quoted']}, rejected quotes {g['rejected_quote']}, abstentions {g['abstained']}, unsupported "
                          f"responses {g['unsupported']}, gateway denials {g['gateway_denied']}.",
                          f"- Reconciled {g['inputs']} input and {g['outputs']} output tokens. "
                          f"Test cost was {g['test_micro_usd']} micro-USD at synthetic rates.", ""])
            if "transfer" in generation:
                first = Counter(generation["rows"][k].get("initial", generation["rows"][k])["outcome"]
                                for k in cases)
                successful = sum("initial" in generation["rows"][k] and
                                 generation["rows"][k]["outcome"] == "quoted" for k in cases)
                lines.extend([f"First pass had {first['abstained']} abstentions. "
                              f"{successful} follow-ups produced accepted quotes. "
                              f"Counting every model response, {g['abstained'] + g['followups']} "
                              f"of {g['calls']} were abstentions.", ""])
            if baseline is not None:
                lines.extend(comparison(cases, rows, baseline["rows"], generation["rows"]))
    if generation is not None and "transfer" in generation:
        test = generation["transfer"]
        check(test["negatives"] == 3 and test["negative_passed"] == 0 and test["positives"] == 2
              and 0 <= test["eligible"] <= 2 and 0 <= test["guard_blocks"] <= 5, "transfer_counts")
        lines.extend(["## Follow-up screening", "",
                      f"Separate synthetic checks admitted {test['eligible']} of two relevant examples "
                      f"and none of three distractors. {test['guard_blocks']} inputs were blocked. "
                      "These measure eligibility only. They do not establish model accuracy.", ""])
    return "\n".join(lines)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("corpus", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--baseline", type=Path)
    args = cli.parse_args()
    try:
        generated = args.output/"qwen-generation.json"
        content = report(read_json(args.corpus), read_json(args.output/"summary.json"),
                         read_json(args.output/"machine-observations.json"),
                         read_json(generated) if generated.exists() else None,
                         read_json(args.baseline) if args.baseline else None)
        with (args.output/"evaluation-report.md").open("x", encoding="utf8") as stream:
            stream.write(content)
        return 0
    except Exception as exc:
        print("INCOMPLETE", type(exc).__name__)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

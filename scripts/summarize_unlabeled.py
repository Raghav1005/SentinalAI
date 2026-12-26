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


def report(corpus, summary, observations):
    fingerprint = prepare(corpus)["corpus"]
    rows = observations["rows"]
    check(summary["corpus"] == observations["corpus"] == fingerprint and
          summary["version"] == observations["version"] == VERSION and
          summary["observations_sha256"] == digest(rows) and
          rows.keys() == corpus["cases"].keys(), "binding")
    lines = ["# Phase 4 machine evaluation", "", "Independent human review is pending. "
             "These are retrieval diagnostics, not accuracy or release metrics.", "",
             "A pair consists of two tenant variants of one scenario. Same and different compare "
             "selected text exactly. One and neither count variants with a selection. "
             "No selection can mean filtering, a tie or a score below threshold.", ""]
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
        lines.append("")
    return "\n".join(lines)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("corpus", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    try:
        content = report(read_json(args.corpus), read_json(args.output/"summary.json"),
                         read_json(args.output/"machine-observations.json"))
        with (args.output/"evaluation-report.md").open("x", encoding="utf8") as stream:
            stream.write(content)
        return 0
    except Exception as exc:
        print("INCOMPLETE", type(exc).__name__)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

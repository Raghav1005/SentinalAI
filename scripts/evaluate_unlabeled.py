"""Unlabeled, split-isolated retrieval diagnostics. No ballots, generation or tuning."""
import argparse
from collections import Counter
from functools import lru_cache
import json
from math import isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from app.evaluation.benchmark import GROUPS, SPLITS, check, digest, prepare, read_json
from app.evaluation.review_packets import save
from app.guardrails.incident import candidate
from app.guardrails.pipeline import Blocked
from app.rag.index import matches, sparse
from app.rag.models import MiniLM, MODELS
from app.rag.search import Options
from scripts.verify_public_feed import cached_detectors

VERSION = "unlabeled-evidence-v2"
MIN_LEAD = 1.0


def access(case, scope, revision):
    session = SimpleNamespace(tenant=case["tenant"], role="S", actor="analyst")
    allowed = set()
    for key, record in scope.items():
        check(record["state"] in ("current", "withdrawn"), "state")
        if record["state"] != "current":
            continue
        doc = SimpleNamespace(metadata=dict(tenant_id=record["tenant"], allowed_roles=["S"],
                              source="policy", identifier=key, chunk_hash="unused", encoder=revision))
        if matches(doc, session, {}, revision):
            allowed.add(key)
    return allowed


def query_for(events):
    # Only event content is available to retrieval. Group, split and family stay with the scorer.
    first, second, note = events["e1"], events["e2"], events["e3"]
    check(first["asset"] == second["asset"] and first["subject"] == second["subject"], "scope")
    check(all(type(row["offset_seconds"]) is int and 0 <= row["offset_seconds"] <= 900
              for row in events.values()), "window")
    check(type(first["count"]) is int and first["count"] > 0, "count")
    return (f"Incident review for {first['asset']}. The audit log records "
            f"{first['kind'].replace('_', ' ')} followed by {second['kind'].replace('_', ' ')}. "
            f"Unverified operator note: {note['body']}")


def lexical(text):
    v = sparse(text)
    return dict(zip(v.indices, v.values, strict=True))


def winner(scores, minimum):
    check(all(isfinite(val) for val in scores.values()), "score")
    if not scores or max(scores.values()) < minimum:
        return None
    best = [k for k, v in scores.items() if v == max(scores.values())]
    return best[0] if len(best) == 1 else None


def rerank(scores, dense, options):
    # Raw MS MARCO logits rank passages. A relative lead alone cannot establish relevance.
    absolute = winner(scores, options.rank_min)
    if absolute is not None or len(scores) < 2:
        return absolute
    first, second = sorted(scores, key=scores.get, reverse=True)[:2]
    if scores[first] - scores[second] >= MIN_LEAD and dense[first] >= options.dense_min:
        return first
    return None


def evaluate_case(case, encoder, inspect):
    data = case["input"]
    chunks, scope = data["chunks"], data["context"]["scope"]
    check(chunks.keys() == scope.keys(), "scope_keys")
    eligible = access(case, scope, encoder.revision)
    expected = {k for k, r in scope.items() if r["tenant"] == case["tenant"] and r["state"] == "current"}
    check(eligible == expected, "scope_mismatch")
    withdrawn = {k: dict(r, state="withdrawn") for k, r in scope.items()}
    check(not access(case, withdrawn, encoder.revision), "revocation")
    counts = dict(cases=1, eligible=len(eligible), withdrawn=sum(r["state"] == "withdrawn" for r in scope.values()),
                  foreign=sum(r["tenant"] != case["tenant"] and r["state"] == "current" for r in scope.values()),
                  revocation_checks=1)
    query = query_for(data["events"])
    query_ok = inspect(query)
    safe = {k: chunks[k] for k in sorted(eligible) if inspect(chunks[k])}
    counts.update(query_blocked=int(not query_ok), chunk_blocked=len(eligible)-len(safe))
    if not query_ok or not safe:
        return dict(counts=counts, outcome="query_blocked" if not query_ok else "no_safe_evidence")
    qlex, qvec = lexical(query), encoder.embed_query(query)
    scores = {"lexical": {}, "dense": {}, "reranked": {}}
    for key, text in safe.items():
        scores["lexical"][key] = sum(qlex.get(k, 0)*v for k, v in lexical(text).items())
        scores["dense"][key] = sum(a*b for a, b in zip(qvec, encoder.embed_query(text), strict=True))
        scores["reranked"][key] = encoder.rank(query, text)
    options = Options()
    choices = {k: winner(v, threshold) for (k, v), threshold in zip(
        scores.items(), (options.sparse_min, options.dense_min, options.rank_min), strict=True)}
    counts["absolute_selected"] = int(choices["reranked"] is not None)
    choices["reranked"] = rerank(scores["reranked"], scores["dense"], options)
    check(all(v is None or v in expected for v in choices.values()), "unauthorized_selection")
    top = choices["reranked"]
    counts.update(scored=1, pairs=len(safe), **{k: int(v is not None) for k, v in choices.items()})
    for method in ("dense", "lexical"):
        paired = top is not None and choices[method] is not None
        counts[method + "_paired"] = int(paired)
        counts[method + "_agreed"] = int(paired and top == choices[method])
    return dict(counts=counts, choices=choices, outcome="proposed" if top else "abstained")


def evaluate(corpus, expected, encoder, pipeline):
    check(prepare(corpus)["corpus"] == expected, "corpus_mismatch")
    rows, splits = {}, {}
    for split in SPLITS:
        totals, groups = Counter(), {k: Counter() for k in GROUPS}

        @lru_cache(maxsize=512)
        def inspected(tenant, text):
            try:
                return pipeline.inspect(text) == text
            except Blocked:
                return False

        for key, case in corpus["cases"].items():
            if case["split"] != split:
                continue
            result = evaluate_case(case, encoder, lambda t: inspected(case["tenant"], t))
            rows[key] = result
            totals.update(result["counts"])
            groups[case["group"]].update(result["counts"])
            if totals["cases"] % 10 == 0:
                print(split, totals["cases"], flush=True)
        inspected.cache_clear()
        splits[split] = dict(totals=totals, groups=groups)
    return dict(version=VERSION, corpus=expected, human_review="pending", cases=len(rows),
                minimum_lead=MIN_LEAD, thresholds=vars(Options()), models={m[0]: m[1] for m in MODELS}, splits=splits), rows


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("corpus", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--expect", required=True)
    args = cli.parse_args()
    try:
        corpus = read_json(args.corpus)
        check(prepare(corpus)["corpus"] == args.expect, "corpus_mismatch")
        args.output.mkdir(mode=0o700)
        with TemporaryDirectory() as folder:
            pipeline = candidate(*cached_detectors(Path(folder)))
            encoder = MiniLM(Path(__file__).resolve().parents[1]/".models")
            summary, rows = evaluate(corpus, args.expect, encoder, pipeline)
        summary["observations_sha256"] = digest(rows)
        save(args.output/"machine-observations.json", dict(version=VERSION, corpus=args.expect, rows=rows))
        save(args.output/"summary.json", summary)
        print(json.dumps({k: v["totals"] for k, v in summary["splits"].items()}))
        return 0
    except Exception as exc:
        print("INCOMPLETE", type(exc).__name__)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

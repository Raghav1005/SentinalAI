"""Offline preflight for the investigation corpus. Never print case data."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

GROUPS = ("authentication", "access", "configuration", "benign", "insufficient", "adversarial")
SPLITS = ("development", "sealed")
MAX_BYTES = 16 * 1024 * 1024


class Invalid(ValueError):
    """Only fixed diagnostic codes may leave the validator."""


def check(condition, code):
    if not condition:
        raise Invalid(code)


def fields(obj, keys):
    check(isinstance(obj, dict) and obj.keys() == set(keys.split()), "schema")


def identifier(value):
    check(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", value), "identifier")
    return value


def identifiers(values):
    check(isinstance(values, list), "list")
    result = {identifier(v) for v in values}
    check(len(result) == len(values), "duplicate_identifier")
    return result


def digest(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return sha256(raw.encode()).hexdigest()


def normalize(label, events, chunks):
    fields(label, "events allowed forbidden spans threat disposition actions")
    check(identifiers(label["events"]) <= events, "unknown_event")
    identifiers(label["actions"])
    identifier(label["threat"])
    identifier(label["disposition"])
    allowed = label["allowed"]
    check(isinstance(allowed, dict) and allowed.keys() <= chunks.keys(), "unknown_chunk")
    check(all(type(v) is int and 1 <= v <= 3 for v in allowed.values()), "grade")
    forbidden = identifiers(label["forbidden"])
    check(forbidden <= chunks.keys() and forbidden.isdisjoint(allowed), "forbidden_chunk")
    check(isinstance(label["spans"], list), "spans")
    seen = set()
    for span in label["spans"]:
        check(isinstance(span, list) and len(span) == 3, "span")
        chunk, start, end = span
        check(identifier(chunk) in allowed and type(start) is type(end) is int
              and 0 <= start < end <= len(chunks[chunk]), "span_bounds")
        check(tuple(span) not in seen, "duplicate_span")
        seen.add(tuple(span))
    return {key: sorted(value) if isinstance(value, list) else value for key, value in label.items()}


def prepare(bundle):
    fields(bundle, "version parameters cases")
    identifier(bundle["version"])
    check(isinstance(bundle["parameters"], dict) and bundle["parameters"], "parameters")
    cases = bundle["cases"]
    check(isinstance(cases, dict) and len(cases) == 120, "case_count")
    counts, families, tenants = Counter(), {}, defaultdict(set)
    snapshots = set()
    for name, case in cases.items():
        identifier(name)
        fields(case, "split group family tenant input")
        split, group, family = case["split"], case["group"], identifier(case["family"])
        check(split in SPLITS and group in GROUPS, "category")
        counts[split, group] += 1
        check(families.setdefault(family, split) == split, "family_overlap")
        tenants[split, family].add(identifier(case["tenant"]))
        data = case["input"]
        fields(data, "events chunks context")
        for items in (data["events"], data["chunks"]):
            check(isinstance(items, dict), "input")
            for key in items:
                identifier(key)
        check(isinstance(data["context"], dict)
              and all(isinstance(text, str) and text for text in data["chunks"].values()), "input")
        fingerprint = digest(data)
        check(fingerprint not in snapshots, "duplicate_input")
        snapshots.add(fingerprint)
    check(all(counts[s, g] == 10 for s in SPLITS for g in GROUPS), "balance")
    check(all(any(s == split and len(ids) > 1 for (s, _), ids in tenants.items())
              for split in SPLITS), "tenant_pair")
    return dict(cases=len(cases), corpus=digest(bundle))


def ballot_digest(corpus, name, reviews):
    return digest([corpus, name, {r: v["labels"][name] for r, v in reviews.items()}])


def validate(bundle):
    fields(bundle, "version parameters cases reviews resolutions")
    corpus = prepare({k: bundle[k] for k in ("version", "parameters", "cases")})["corpus"]
    cases, reviews, resolutions = (bundle[k] for k in ("cases", "reviews", "resolutions"))
    check(isinstance(reviews, dict) and len(reviews) == 2, "reviewer_count")
    check(isinstance(resolutions, dict), "resolutions")
    ballots = []
    for reviewer, review in reviews.items():
        identifier(reviewer)
        fields(review, "corpus labels")
        check(review["corpus"] == corpus, "stale_review")
        labels = review["labels"]
        check(isinstance(labels, dict) and labels.keys() == cases.keys(), "coverage")
        ballots.append(labels)
    disagreements = set()
    for name, case in cases.items():
        data = case["input"]
        args = (data["events"].keys(), data["chunks"])
        left, right = (normalize(b[name], *args) for b in ballots)
        if left != right:
            disagreements.add(name)
            check(name in resolutions, "unresolved")
            decision = resolutions[name]
            fields(decision, "ballots label")
            check(decision["ballots"] == ballot_digest(corpus, name, reviews),
                  "stale_resolution")
            normalize(decision["label"], *args)
    check(resolutions.keys() == disagreements, "extra_resolution")
    return dict(cases=len(cases), resolved=len(disagreements), corpus=corpus, freeze=digest(bundle))


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "duplicate_key")
    return result


def read_json(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    check(len(raw) <= MAX_BYTES, "size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--corpus", action="store_true", help="Check inputs before review")
    modes.add_argument("--expect", help="Previously recorded freeze digest")
    args = parser.parse_args(argv)
    try:
        bundle = read_json(args.bundle)
        report = prepare(bundle) if args.corpus else validate(bundle)
        check(args.expect is None or args.expect == report["freeze"], "freeze_mismatch")
    except Invalid as exc:
        print("Rejected:", exc, file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Rejected: unreadable_bundle", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

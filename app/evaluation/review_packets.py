"""Offline custodian utilities for two independently labeled benchmark packets."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

from app.evaluation.benchmark import (
    MAX_BYTES, Invalid, ballot_digest, check, digest, fields, identifiers, normalize,
    prepare, read_json, validate,
)


def issue(corpus, reviewers):
    fingerprint = prepare(corpus)["corpus"]
    check(len(identifiers(reviewers)) == 2, "reviewer_count")
    manifest = dict(corpus=fingerprint, reviewers={})
    packets = []
    for reviewer in reviewers:
        # Sorting independent random aliases also hides the original case ordering.
        aliases = dict(sorted((uuid4().hex, name) for name in corpus["cases"]))
        manifest["reviewers"][reviewer] = aliases
        rows = {}
        for alias, name in aliases.items():
            case = corpus["cases"][name]
            rows[alias] = dict(tenant=case["tenant"], input=deepcopy(case["input"]), label=None)
        packets.append(dict(corpus=fingerprint, reviewer=reviewer, cases=rows))
    return manifest, packets


def check_packet(packet, *, decisions=False):
    """Report only local row numbers and fixed diagnostic codes to a reviewer."""
    fields(packet, "batch cases" if decisions else "corpus reviewer cases")
    rows = packet["cases"]
    check(isinstance(rows, dict) and (1 if decisions else 120) <= len(rows) <= 120, "coverage")
    issues = {}
    for number, row in enumerate(rows.values(), 1):
        try:
            fields(row, "tenant input label")
            data = row["input"]
            fields(data, "events chunks context")
            check(isinstance(data["events"], dict) and isinstance(data["chunks"], dict)
                  and all(isinstance(v, str) for v in data["chunks"].values()), "input")
            check(row["label"] is not None, "missing_label")
            normalize(row["label"], data["events"].keys(), data["chunks"])
        except Invalid as exc:
            issues[number] = str(exc)
    return dict(cases=len(rows), issues=issues)


def collect(corpus, manifest, packets, expected):
    check(digest(manifest) == expected, "manifest_mismatch")
    fingerprint = prepare(corpus)["corpus"]
    fields(manifest, "corpus reviewers")
    check(manifest["corpus"] == fingerprint, "stale_corpus")
    mappings = manifest["reviewers"]
    check(isinstance(mappings, dict) and len(mappings) == 2, "reviewer_count")
    identifiers(list(mappings))
    reviews = {}
    normalized = {}
    for packet in packets:
        fields(packet, "corpus reviewer cases")
        reviewer = packet["reviewer"]
        check(isinstance(reviewer, str) and reviewer in mappings and reviewer not in reviews,
              "reviewer_mismatch")
        check(packet["corpus"] == fingerprint, "stale_review")
        aliases, rows = mappings[reviewer], packet["cases"]
        check(isinstance(aliases, dict) and len(aliases) == len(corpus["cases"])
              and identifiers(list(aliases.values())) == corpus["cases"].keys(), "mapping")
        check(isinstance(rows, dict) and rows.keys() == aliases.keys(), "coverage")
        labels = {}
        normalized[reviewer] = {}
        for alias, name in aliases.items():
            row, original = rows[alias], corpus["cases"][name]
            fields(row, "tenant input label")
            check(row["tenant"] == original["tenant"] and digest(row["input"]) == digest(original["input"]),
                  "changed_input")
            check(row["label"] is not None, "missing_label")
            data = original["input"]
            normalized[reviewer][name] = normalize(row["label"], data["events"].keys(), data["chunks"])
            labels[name] = row["label"]
        reviews[reviewer] = dict(corpus=fingerprint, labels=labels)
    check(reviews.keys() == mappings.keys(), "reviewer_count")
    left, right = normalized.values()
    resolutions = {name: dict(ballots=ballot_digest(fingerprint, name, reviews), label=None)
                   for name in corpus["cases"] if left[name] != right[name]}
    return dict(**corpus, reviews=reviews, resolutions=resolutions)


def dispute_packet(bundle):
    """Create a blind third assessment from a freshly collected bundle."""
    batch = digest(bundle)
    rows = {}
    for name, resolution in bundle["resolutions"].items():
        case = bundle["cases"][name]
        rows[resolution["ballots"]] = dict(tenant=case["tenant"], input=deepcopy(case["input"]), label=None)
    return dict(batch=batch, cases=dict(sorted(rows.items())))


def apply_decisions(bundle, packet):
    fields(packet, "batch cases")
    check(packet["batch"] == digest(bundle), "stale_decisions")
    rows = packet["cases"]
    resolutions = bundle["resolutions"]
    check(resolutions and isinstance(rows, dict)
          and rows.keys() == {r["ballots"] for r in resolutions.values()}, "decision_coverage")
    proposed = {}
    for name, resolution in resolutions.items():
        row = rows[resolution["ballots"]]
        fields(row, "tenant input label")
        original = bundle["cases"][name]
        check(row["tenant"] == original["tenant"] and digest(row["input"]) == digest(original["input"]),
              "changed_input")
        check(row["label"] is not None, "missing_label")
        proposed[name] = dict(ballots=resolution["ballots"], label=row["label"])
    return {**bundle, "resolutions": proposed}


def save(path, value):
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2).encode()
    check(len(raw) <= MAX_BYTES, "size")
    # Exclusive creation prevents overwriting completed ballots or following existing links.
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("issue")
    create.add_argument("corpus", type=Path)
    create.add_argument("directory", type=Path)
    create.add_argument("--reviewers", nargs=2, required=True)
    inspect = commands.add_parser("check")
    inspect.add_argument("packet", type=Path)
    inspect.add_argument("--decisions", action="store_true", help="Check a disputes-only packet")
    merge = commands.add_parser("collect")
    merge.add_argument("corpus", type=Path)
    merge.add_argument("manifest", type=Path)
    merge.add_argument("packets", nargs=2, type=Path)
    merge.add_argument("output", type=Path)
    mode = merge.add_mutually_exclusive_group()
    mode.add_argument("--disputes-only", action="store_true", help="Export disputed inputs without ballots")
    mode.add_argument("--decisions", type=Path, help="Completed disputes-only packet")
    mode.add_argument("--adjudicated", type=Path, help="Copy of the disputed bundle with decisions filled in")
    merge.add_argument("--expect", required=True, help="Manifest digest saved during issue")
    args = parser.parse_args(argv)
    try:
        if args.action == "check":
            result = check_packet(read_json(args.packet), decisions=args.decisions)
            print(json.dumps(result))
            return int(bool(result["issues"]))
        corpus = read_json(args.corpus)
        if args.action == "issue":
            manifest, packets = issue(corpus, args.reviewers)
            args.directory.mkdir(mode=0o700)
            for i, packet in enumerate(packets, 1):
                save(args.directory / f"review-{i}.json", packet)
            save(args.directory / "private-manifest.json", manifest)
            result = dict(corpus=manifest["corpus"], manifest=digest(manifest), packets=len(packets))
        else:
            bundle = collect(corpus, read_json(args.manifest), [read_json(p) for p in args.packets],
                             args.expect)
            disputes = len(bundle["resolutions"])
            result = dict(cases=len(bundle["cases"]), unresolved=disputes)
            if args.disputes_only:
                check(disputes > 0, "no_disputes")
                bundle = dispute_packet(bundle)
            elif args.decisions:
                bundle = apply_decisions(bundle, read_json(args.decisions))
                result["unresolved"] = 0
            elif args.adjudicated:
                decisions = read_json(args.adjudicated)
                fields(decisions, "version parameters cases reviews resolutions")
                proposed = decisions.pop("resolutions")
                original = {k: v for k, v in bundle.items() if k != "resolutions"}
                check(digest(decisions) == digest(original), "changed_ballots_or_corpus")
                bundle["resolutions"] = proposed
                result["unresolved"] = 0
            if not result["unresolved"]:
                result.update(validate(bundle))
            save(args.output, bundle)
    except Invalid as exc:
        print("Rejected:", exc, file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Rejected: packet_io_or_encoding", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result.get("unresolved") else 0


if __name__ == "__main__":
    raise SystemExit(main())

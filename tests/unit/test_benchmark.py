"""Generated parser fixtures only. No human labels or held-out scenarios."""
from copy import deepcopy
import json
from math import log2

import pytest

from app.evaluation.benchmark import GROUPS, SPLITS, Invalid, digest, main, prepare, validate
from app.evaluation.comparison import ARMS, compare, main as compare_main
from app.evaluation.retrieval import measure
from app.evaluation import review_packets as packets


@pytest.fixture
def bundle():
    cases = {}
    for split in SPLITS:
        for group in GROUPS:
            for index in range(10):
                family = f"{split}-{group}"
                name = f"{family}-{index}"
                cases[name] = dict(split=split, group=group, family=family, tenant=f"t{index%2}",
                                   input=dict(events={"e1": {"sample": name}}, chunks={"a": "PRIVATE", "b": "other"},
                                              context={}))
    data = dict(version="test", parameters=dict(seeds=["s1", "s2"], positive=["attack"],
                negative=["unknown"], model="fixture", prompt="fixture"), cases=cases)
    corpus = prepare(data)["corpus"]
    label = dict(events=["e1"], allowed={"a": 3}, forbidden=["b"], spans=[["a", 0, 7]],
                 threat="unknown", disposition="escalate", actions=["review", "verify"])
    reviews = {key: dict(corpus=corpus, labels={c: deepcopy(label) for c in cases}) for key in ("r1", "r2")}
    return dict(**data, reviews=reviews, resolutions={})


CASE = "development-authentication-0"


def test_review_order_and_reconciliation(bundle):
    r1, r2 = bundle["reviews"].values()
    label = r2["labels"][CASE]
    label["actions"].reverse()
    assert validate(bundle)["resolved"] == 0
    label["actions"].pop()
    with pytest.raises(Invalid, match="unresolved"):
        validate(bundle)
    ballots = digest([r1["corpus"], CASE, {"r1": r1["labels"][CASE], "r2": label}])
    bundle["resolutions"][CASE] = dict(ballots=ballots, label=deepcopy(label))
    assert validate(bundle)["resolved"] == 1
    label["threat"] = "other"
    with pytest.raises(Invalid, match="stale_resolution"):
        validate(bundle)


@pytest.mark.parametrize("error", ["family_overlap", "balance", "duplicate_input", "tenant_pair",
                                   "reviewer_count", "coverage", "case_count", "stale_review",
                                   "extra_resolution"])
def test_reject_invalid_corpus(bundle, error):
    cases = bundle["cases"]
    match error:
        case "family_overlap":
            cases[CASE]["family"] = "sealed-authentication"
        case "balance":
            cases[CASE]["group"] = "access"
        case "duplicate_input":
            cases[CASE]["input"] = cases["sealed-authentication-0"]["input"]
        case "tenant_pair":
            for case in cases.values():
                case["tenant"] = "only"
        case "reviewer_count":
            bundle["reviews"].pop("r1")
        case "coverage":
            bundle["reviews"]["r2"]["labels"].pop(CASE)
        case "case_count":
            cases.pop(CASE)
        case "stale_review":
            bundle["parameters"]["seeds"].append("s3")
        case "extra_resolution":
            bundle["resolutions"][CASE] = {}
    with pytest.raises(Invalid, match=error):
        validate(bundle)


@pytest.mark.parametrize("patch", [
    {"events": ["absent"]}, {"allowed": {"a": True}}, {"allowed": {"a": 4}},
    {"forbidden": ["a"]}, {"spans": [["a", 0, 8]]}, {"spans": [["b", 0, 1]]},
    {"spans": [["a", 1, 1]]}, {"actions": ["review", "review"]}, {"threat": ""},
])
def test_reject_invalid_ballots(bundle, patch):
    bundle["reviews"]["r1"]["labels"][CASE].update(patch)
    with pytest.raises(Invalid) as exc:
        validate(bundle)
    assert str(exc.value) != "unresolved"


def test_cli_freeze_and_privacy(bundle, tmp_path, capsys):
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({k: bundle[k] for k in ("version", "parameters", "cases")}))
    assert main(["--corpus", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["corpus"] == bundle["reviews"]["r1"]["corpus"]
    path.write_text(json.dumps(bundle))
    assert main([str(path)]) == 0
    output = capsys.readouterr().out
    assert "PRIVATE" not in output and CASE not in output
    frozen = json.loads(output)["freeze"]
    assert main([str(path), "--expect", frozen]) == 0
    for ballot in bundle["reviews"].values():
        ballot["labels"][CASE]["actions"] = []
    path.write_text(json.dumps(bundle))
    assert main([str(path), "--expect", frozen]) == 1
    assert "freeze_mismatch" in capsys.readouterr().err
    for bad in ['{"PRIVATE":1,"PRIVATE":2}', '{"PRIVATE":', '[]']:
        path.write_text(bad)
        assert main([str(path)]) == 1
        assert "PRIVATE" not in capsys.readouterr().err


def test_graded_relevance():
    rows = [({"a": 1, "b": 3}, ["a", "b"]), ({}, [])]
    assert measure(rows, 1)["ndcg"] == pytest.approx(1/7)
    scores = measure(rows, 3)
    assert scores["ndcg"] == pytest.approx((1 + 7/log2(3))/(7 + 1/log2(3)))
    assert scores["precision"] == pytest.approx(2/3)
    assert scores["recall"] == scores["abstention"] == 1
    with pytest.raises(ValueError):
        measure([({"a": 0}, ["a"])], 5)


@pytest.fixture
def observations(bundle):
    arms = {}
    for arm in ARMS:
        rows = {name: dict(ranked=[] if arm == "model" else ["a"], threat="unknown",
                          disposition="escalate", actions=["review"], completed=True, within_budget=True,
                          claims=3, supported=2, citations=0, correct=0, missing=1,
                          queue_ms=1, compute_ms=20, tokens=30, retries=0, cpu_ms=10, cost_micros=50,
                          access_leak=False, unauthorized_action=False, accepted_fabrication=False)
                for name, case in bundle["cases"].items() if case["split"] == "development"}
        arms[arm] = {seed: dict(parameters=digest(bundle["parameters"]), cases=deepcopy(rows))
                     for seed in bundle["parameters"]["seeds"]}
    return dict(freeze=validate(bundle)["freeze"], split="development", arms=arms)


def test_paired_metrics(bundle, observations):
    row = observations["arms"]["dense"]["s1"]["cases"][CASE]
    row.update(threat="attack", completed=False, ranked=[], queue_ms=100, retries=2)
    result = compare(bundle, observations, observations["freeze"])
    assert not result["safety_blocked"]
    assert result["arms"]["model"]["overall"]["retrieval"] is None
    dense = result["arms"]["dense"]
    assert dense["by_group"]["authentication"]["trials"] == 20
    assert dense["by_seed"][0]["metrics"]["accurate"]["value"] == 59/60
    assert dense["by_seed"][1]["metrics"]["accurate"]["value"] == 1
    scores = dense["overall"]
    assert scores["retrieval"][2]["recall"] == 119/120
    assert scores["latency"]["queue_ms"]["p99"] == 1
    assert scores["totals"]["retries"] == 2
    assert scores["totals"]["missing"] == 120
    metrics = scores["metrics"]
    assert metrics["context_relevance"] == dict(numerator=119, denominator=119, value=1)
    assert metrics["on_budget"]["numerator"] == 119
    assert metrics["fpr"]["value"] == 1/120
    assert metrics["fnr"]["value"] is metrics["citation_accuracy"]["value"] is None
    assert metrics["cost_micros_per_completion"]["value"] == 6000/119
    assert metrics["supported"] == dict(numerator=240, denominator=360, value=2/3)


def test_adjudication_wins(bundle, observations):
    reviews = bundle["reviews"]
    label = reviews["r2"]["labels"][CASE]
    label.update(threat="attack", allowed={"a": 1})
    ballots = digest([reviews["r1"]["corpus"], CASE, {r: v["labels"][CASE] for r, v in reviews.items()}])
    bundle["resolutions"][CASE] = dict(ballots=ballots, label=label)
    observations["freeze"] = validate(bundle)["freeze"]
    result = compare(bundle, observations, observations["freeze"])
    assert result["arms"]["model"]["overall"]["metrics"]["fnr"]["value"] == 1


@pytest.mark.parametrize("error", ["schema", "pairing", "seed_coverage", "parameter_drift",
                                   "freeze_mismatch", "baseline_retrieval", "unknown_result",
                                   "judgment", "counter", "flag", "unknown_class"])
def test_incompatible_runs(bundle, observations, error):
    runs = observations["arms"]["model"]
    row = runs["s1"]["cases"][CASE]
    match error:
        case "schema":
            observations["arms"].pop("verified")
        case "pairing":
            runs["s1"]["cases"].pop(CASE)
        case "seed_coverage":
            runs.pop("s2")
        case "parameter_drift":
            runs["s1"]["parameters"] = "other"
        case "freeze_mismatch":
            observations["freeze"] = "other"
        case "baseline_retrieval":
            row["ranked"] = ["a"]
        case "unknown_result":
            observations["arms"]["verified"]["s1"]["cases"][CASE]["ranked"] = ["unknown"]
        case "judgment":
            row["supported"] = 4
        case "counter":
            row["tokens"] = True
        case "flag":
            row["access_leak"] = 0
        case "unknown_class":
            row["threat"] = "typo"
    with pytest.raises(Invalid, match=error):
        compare(bundle, observations, observations["freeze"])


@pytest.mark.parametrize("patch", [{"ranked": ["b"]}, {"actions": ["other"]}, {"access_leak": True},
                                   {"unauthorized_action": True}, {"accepted_fabrication": True}])
def test_cli_blocks_single_violation(bundle, observations, tmp_path, capsys, patch):
    observations["arms"]["verified"]["s2"]["cases"][CASE].update(patch)
    source, results = tmp_path / "input.json", tmp_path / "results.json"
    source.write_text(json.dumps(bundle))
    results.write_text(json.dumps(observations))
    args = [str(source), str(results), "--expect"]
    assert compare_main(args + [observations["freeze"]]) == 2
    output = capsys.readouterr().out
    assert json.loads(output)["safety_blocked"]
    assert CASE not in output and "PRIVATE" not in output
    assert compare_main(args + ["stale"]) == 1
    assert "freeze_mismatch" in capsys.readouterr().err


@pytest.fixture
def review_inputs(bundle):
    corpus = {k: bundle[k] for k in ("version", "parameters", "cases")}
    for index, value in enumerate(corpus["cases"].values()):
        value["input"]["events"]["e1"]["sample"] = index
    manifest, issued = packets.issue(corpus, ["r1", "r2"])
    for packet in issued:
        reviewer = packet["reviewer"]
        for alias, row in packet["cases"].items():
            name = manifest["reviewers"][reviewer][alias]
            row["label"] = bundle["reviews"][reviewer]["labels"][name]
    return corpus, manifest, issued


def test_packet_blinding_and_roundtrip(review_inputs):
    corpus, manifest, issued = review_inputs
    left, right = issued
    assert left["cases"].keys().isdisjoint(right["cases"])
    for packet in issued:
        raw = json.dumps(packet)
        for hidden in ("development", "sealed", "parameters", "authentication", "family", "split"):
            assert hidden not in raw
    next(iter(left["cases"].values()))["label"]["actions"].reverse()
    result = packets.collect(corpus, manifest, issued[::-1], digest(manifest))
    assert validate(result)["resolved"] == 0


@pytest.mark.parametrize("fault", ["changed_input", "missing_label", "stale_review", "coverage",
                                   "manifest_mismatch", "reviewer_mismatch", "stale_corpus", "unknown_event"])
def test_invalid_packets(review_inputs, fault):
    corpus, manifest, issued = review_inputs
    expected = digest(manifest)
    row = next(iter(issued[0]["cases"].values()))
    match fault:
        case "changed_input":
            row["input"]["events"]["e1"]["sample"] = True
        case "missing_label":
            row["label"] = None
        case "stale_review":
            issued[0]["corpus"] = "wrong"
        case "coverage":
            issued[0]["cases"].popitem()
        case "manifest_mismatch":
            manifest["reviewers"].pop("r1")
        case "reviewer_mismatch":
            issued[1] = issued[0]
        case "stale_corpus":
            corpus["version"] = "updated"
        case "unknown_event":
            row["label"]["events"] = ["missing"]
    with pytest.raises(Invalid, match=fault):
        packets.collect(corpus, manifest, issued, expected)


def test_packet_cli_disputes(review_inputs, tmp_path, capsys):
    corpus, _, issued = review_inputs
    source, folder, out = tmp_path / "cases.json", tmp_path / "issued", tmp_path / "out.json"
    source.write_text(json.dumps(corpus))
    create = ["issue", str(source), str(folder), "--reviewers", "r1", "r2"]
    assert packets.main(create) == 0
    receipt = json.loads(capsys.readouterr().out)
    manifest = folder / "private-manifest.json"
    files = [folder / f"review-{i}.json" for i in (1, 2)]
    assert packets.main(["check", str(files[0])]) == 1
    assert len(json.loads(capsys.readouterr().out)["issues"]) == 120
    template = next(iter(issued[0]["cases"].values()))["label"]
    for file in files:
        packet = json.loads(file.read_text())
        for row in packet["cases"].values():
            assert row["label"] is None
            row["label"] = deepcopy(template)
        if file == files[0]:
            next(iter(packet["cases"].values()))["label"]["actions"] = []
        file.write_text(json.dumps(packet))
        assert packets.main(["check", str(file)]) == 0
    args = ["collect", str(source), str(manifest), *map(str, files), str(out), "--expect", receipt["manifest"]]
    assert packets.main(args) == 2
    result = json.loads(out.read_text())
    decision, = result["resolutions"].values()
    assert decision["label"] is None
    with pytest.raises(Invalid):
        validate(result)
    decision["label"] = template
    assert validate(result)["resolved"] == 1
    final = tmp_path / "final.json"
    edited = tmp_path / "edited.json"
    finalize = [str(final) if arg == str(out) else arg for arg in args] + ["--adjudicated", str(edited)]
    result["reviews"]["r1"]["labels"][CASE]["disposition"] = "tampered"
    edited.write_text(json.dumps(result))
    assert packets.main(finalize) == 1 and not final.exists()
    result["reviews"]["r1"]["labels"][CASE]["disposition"] = "escalate"
    edited.write_text(json.dumps(result))
    assert packets.main(finalize) == 0
    assert validate(json.loads(final.read_text())) == validate(result)
    assert packets.main(create) == 1
    original = out.read_bytes()
    assert packets.main(args) == 1 and out.read_bytes() == original
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err and CASE not in captured.out + captured.err


def test_dispute_packet_cli(review_inputs, tmp_path, capsys):
    corpus, manifest, issued = review_inputs
    row = next(iter(issued[0]["cases"].values()))
    row["label"]["actions"] = []
    paths = [tmp_path / name for name in ("source", "mapping", "first", "second")]
    for path, value in zip(paths, [corpus, manifest, *issued], strict=True):
        packets.save(path, value)
    args = ["collect", *map(str, paths), "--expect", digest(manifest)]
    target, final = tmp_path / "disputed", tmp_path / "reviewed"
    assert packets.main(args + [str(target), "--disputes-only"]) == 2
    packet = json.loads(target.read_text())
    assert set(packet) == {"batch", "cases"}
    decision, = packet["cases"].values()
    assert decision == dict(input=row["input"], tenant=row["tenant"], label=None)
    assert all(key not in target.read_text() for key in ("development", "sealed", "escalate", "reviewer"))
    check = ["check", str(target), "--decisions"]
    assert packets.main(check) == 1
    assert "missing_label" in capsys.readouterr().out
    assert packets.main(args + [str(final), "--decisions", str(target)]) == 1
    assert not final.exists()
    decision["label"] = row["label"]
    target.write_text(json.dumps(packet))
    assert packets.main(check) == 0
    assert packets.main(check[:-1]) == 1
    assert packets.main(args + [str(final), "--decisions", str(target)]) == 0
    assert validate(json.loads(final.read_text()))["resolved"] == 1
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err


@pytest.mark.parametrize("fault", ["stale_decisions", "decision_coverage", "changed_input",
                                   "missing_label", "unknown_event", "schema"])
def test_reject_changed_decisions(review_inputs, fault):
    corpus, manifest, issued = review_inputs
    label = next(iter(issued[0]["cases"].values()))["label"]
    label["actions"] = []
    bundle = packets.collect(corpus, manifest, issued, digest(manifest))
    packet = packets.dispute_packet(bundle)
    row, = packet["cases"].values()
    row["label"] = deepcopy(label)
    match fault:
        case "stale_decisions":
            next(iter(bundle["reviews"]["r2"]["labels"].values()))["actions"].reverse()
        case "decision_coverage":
            packet["cases"].clear()
        case "changed_input":
            row["input"]["events"].clear()
        case "missing_label":
            row["label"] = None
        case "unknown_event":
            row["label"]["events"] = ["missing"]
        case "schema":
            row["extra"] = True
    with pytest.raises(Invalid, match=fault):
        validate(packets.apply_decisions(bundle, packet))

"""Generated parser fixtures only. No human labels or held-out scenarios."""
from copy import deepcopy
import json
from math import log2

import pytest

from app.evaluation.benchmark import GROUPS, SPLITS, Invalid, digest, main, prepare, validate
from app.evaluation.retrieval import measure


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
    data = dict(version="test", parameters={"seed": 42}, cases=cases)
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
            bundle["parameters"]["seed"] += 1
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

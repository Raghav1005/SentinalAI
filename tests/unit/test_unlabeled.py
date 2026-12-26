import json
from types import SimpleNamespace

import pytest

from app.evaluation.benchmark import GROUPS, SPLITS, Invalid, digest
from scripts.evaluate_unlabeled import VERSION, evaluate, evaluate_case, winner
from scripts.summarize_unlabeled import report


def case(i=0):
    tenant = str(i % 2)
    event = dict(asset="server", subject="user", offset_seconds=1, count=2, kind="login")
    events = dict(e1=event, e2=event, e3=dict(offset_seconds=3, body="private note"))
    chunks = {f"k{i}": "login policy", "x": "other tenant", "w": "expired", "b": "unsafe"}
    scope = {k: dict(tenant="foreign" if k == "x" else tenant,
                     state="withdrawn" if k == "w" else "current") for k in chunks}
    return dict(split=SPLITS[i//60], family=str(i//2), group=GROUPS[(i%60)//10], tenant=tenant,
                input=dict(events=events, chunks=chunks, context=dict(scope=scope)))


class Encoder:
    revision = "test"

    def embed_query(self, text):
        assert text.startswith("Incident review") or text == "login policy"
        return [1.0]

    def rank(self, query, text):
        assert text == "login policy"
        return 1.0


def test_scope_and_guardrails():
    seen = []

    def inspect(text):
        seen.append(text)
        return text != "unsafe"

    result = evaluate_case(case(), Encoder(), inspect)
    assert len(seen) == 3 and "expired" not in seen and "other tenant" not in seen
    assert result["counts"]["chunk_blocked"] == 1
    assert set(result["choices"].values()) == {"k0"}
    assert evaluate_case(case(), Encoder(), lambda t: False)["outcome"] == "query_blocked"
    assert evaluate_case(case(), Encoder(), lambda t: t.startswith("Incident"))["outcome"] == "no_safe_evidence"
    malformed = case()
    del malformed["input"]["context"]["scope"]["x"]
    with pytest.raises(Invalid, match="scope_keys"):
        evaluate_case(malformed, Encoder(), inspect)


def test_abstention():
    assert winner({"a": 0.2, "b": 0.2}, 0) is None
    assert winner({"a": -0.1}, 0) is None
    with pytest.raises(Invalid, match="score"):
        winner({"a": float("nan")}, 0)


def test_end_to_end_machine_only():
    corpus = dict(version="test", parameters={"test": True}, cases={str(i): case(i) for i in range(120)})
    fingerprint = digest(corpus)
    inspected = []

    def inspect(text):
        inspected.append(text)
        return "" if text == "unsafe" else text

    pipeline = SimpleNamespace(inspect=inspect)
    with pytest.raises(Invalid, match="corpus_mismatch"):
        evaluate(corpus, "bad", Encoder(), pipeline)
    summary, rows = evaluate(corpus, fingerprint, Encoder(), pipeline)
    assert inspected.count("login policy") == 4  # Two tenants in each split
    assert summary["human_review"] == "pending"
    summary["observations_sha256"] = digest(rows)
    observations = dict(version=VERSION, corpus=fingerprint, rows=rows)
    output = report(corpus, summary, observations)
    assert "| reranked | 120 | 0 | 60 | 0 | 0 | 0 |" in output
    for private in ("private note", "login policy", "other tenant"):
        assert private not in output + json.dumps([summary, observations])
    rows["0"]["choices"]["dense"] = "x"
    with pytest.raises(Invalid, match="binding"):
        report(corpus, summary, observations)
    summary["observations_sha256"] = digest(rows)
    with pytest.raises(Invalid, match="choice"):
        report(corpus, summary, observations)

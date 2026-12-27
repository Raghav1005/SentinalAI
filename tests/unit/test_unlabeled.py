import json
from types import SimpleNamespace

import pytest

from app.evaluation.benchmark import GROUPS, SPLITS, Invalid, digest
from scripts.evaluate_unlabeled import VERSION, evaluate, evaluate_case, rerank, winner
from app.rag.search import Options
from scripts.generate_unlabeled import classify, prompt_for
from scripts.summarize_unlabeled import generation_totals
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
    from scripts.generate_unlabeled import PROMPT_VERSION, PIN

    def trial(outcome):
        item = dict(outcome=outcome, inputs=10, outputs=2, test_micro_usd=1)
        outputs = {key: item for key in rows}
        splits = {split: generation_totals([k for k, c in corpus["cases"].items() if c["split"] == split],
                                           rows, outputs) for split in SPLITS}
        return dict(version=VERSION, model=PIN, ledger_reconciled=True, corpus=fingerprint,
                    observations_sha256=digest(rows), rows=outputs, splits=splits)

    baseline = trial("abstained")
    current = trial("quoted")
    current.update(prompt_version=PROMPT_VERSION, controls=dict(calls=4, quoted=2, abstained=2,
                                                               inputs=10, outputs=5, test_micro_usd=4))
    result = report(corpus, summary, observations, current, baseline)
    assert "120 changed from abstention to quote" in result
    assert "private note" not in result
    baseline["observations_sha256"] = "wrong"
    with pytest.raises(Invalid, match="generation_binding"):
        report(corpus, summary, observations, current, baseline)
    current["controls"]["abstained"] = 0
    with pytest.raises(Invalid, match="control_counts"):
        report(corpus, summary, observations, current)
    rows["0"]["choices"]["dense"] = "x"
    with pytest.raises(Invalid, match="binding"):
        report(corpus, summary, observations)
    summary["observations_sha256"] = digest(rows)
    with pytest.raises(Invalid, match="choice"):
        report(corpus, summary, observations)


def test_relative_lead_requires_support():
    options = Options()
    dense = {"a": 0.25, "b": 0.9}
    assert rerank({"a": -4, "b": -5}, dense, options) == "a"
    assert rerank({"a": -4, "b": -4.1}, dense, options) is None
    assert rerank({"a": -4, "b": -4}, dense, options) is None
    assert rerank({"a": -4}, dense, options) is None
    assert rerank({"a": -4, "b": -6}, dict(dense, a=0.24), options) is None
    assert rerank({"a": 1}, dense, options) == "a"
    with pytest.raises(Invalid):
        rerank({"a": float("inf")}, dense, options)


def test_generation_checks_scope_fields_envelope_and_exact_quote():
    inspected = []
    guard = SimpleNamespace(inspect=lambda text: inspected.append(text) or text)
    for choice in ("x", "w"):
        with pytest.raises(Invalid):
            prompt_for(case(), choice, guard)
    assert not inspected
    prompt, passage = prompt_for(case(), "k0", guard)
    assert len(inspected) == 4 and inspected[-1] == prompt
    assert "private note" in inspected[0] and "private note" not in prompt
    assert json.loads(prompt)["question"] == inspected[1]
    assert inspected[1].endswith("?") and "server" in inspected[1]
    for field in inspected:
        changed = SimpleNamespace(inspect=lambda t: "changed" if t == field else t)
        with pytest.raises(PermissionError):
            prompt_for(case(), "k0", changed)
    assert json.loads(prompt)["passages"] == [{"text": "login policy"}]
    assert "other tenant" not in prompt and "expired" not in prompt
    guard.inspect = lambda t: "" if t.startswith("{") else t
    with pytest.raises(PermissionError):
        prompt_for(case(), "k0", guard)
    answer = SimpleNamespace(uncertainty="extractive", summary=passage)
    assert classify(answer, passage) == "quoted"
    answer.summary = "No evidence"
    assert classify(answer, passage) == "unsupported"
    answer.uncertainty = "insufficient"
    assert classify(answer, passage) == "abstained"


def test_generation_totals_require_matching_proposal_and_cost():
    rows = {"a": {}, "b": {"choices": {"reranked": "k1"}}}
    generated = {"a": dict(outcome="no_proposal"),
                 "b": dict(outcome="quoted", inputs=101, outputs=90, test_micro_usd=2)}
    assert generation_totals(rows, rows, generated)["calls"] == 1
    generated["b"]["test_micro_usd"] = 1
    with pytest.raises(Invalid, match="cost"):
        generation_totals(rows, rows, generated)
    generated["a"]["outcome"] = "prompt_blocked"
    with pytest.raises(Invalid, match="proposal"):
        generation_totals(rows, rows, generated)


def test_machine_run_separates_budgets_and_skips_blocked_prompts(monkeypatch):
    from scripts import generate_unlabeled as runner

    cases = {str(i): case(i) for i in (0, 1, 60, 61)}
    rows = {k: dict(outcome="proposed", choices={"reranked": f"k{k}"}) for k in cases}
    rows["1"] = {}
    cases["60"]["input"]["chunks"]["k60"] = "deny"
    pipeline = SimpleNamespace(inspect=lambda text: "" if text == "deny" else text)
    provider = SimpleNamespace(counts=[])
    reconciled = {}

    def generate(factory, analyst, model, guard, prompt, passage):
        assert passage == "login policy"
        model.counts.append((10, 1))
        return dict(outcome="abstained", inputs=10, outputs=1, test_micro_usd=1)

    def ledger(factory, admin, totals):
        assert admin.tenant not in reconciled
        reconciled[admin.tenant] = totals["calls"]

    monkeypatch.setattr(runner, "setup", lambda *args: lambda **kwargs: None)
    monkeypatch.setattr(runner, "execute", lambda *args: None)
    monkeypatch.setattr(runner, "generate", generate)
    monkeypatch.setattr(runner, "reconcile", ledger)
    result = runner.run(None, None, cases, rows, pipeline, provider)
    assert sorted(reconciled.values()) == [0, 0, 1, 1]
    assert result["rows"]["1"] == {"outcome": "no_proposal"}
    assert result["rows"]["60"] == {"outcome": "prompt_blocked"}
    for split in SPLITS:
        assert result["splits"][split]["calls"] == 1
        assert result["splits"][split]["abstained"] == 1
    assert "login policy" not in json.dumps(result)
    reconciled.clear()
    provider.counts.clear()
    with pytest.raises(Invalid, match="development"):
        runner.run(None, None, cases, rows, pipeline, provider, gate=True)
    assert len(reconciled) == 2 and len(provider.counts) == 1


def test_unconfirmed_generation_stops_run(monkeypatch):
    from scripts import generate_unlabeled as runner
    from app.operations import dispatched

    async def timeout(*args):
        dispatched()
        raise PermissionError()

    monkeypatch.setattr(runner.SummaryGateway, "run", timeout)
    analyst = SimpleNamespace(tenant="a", actor="b")
    with pytest.raises(Invalid, match="dispatch"):
        runner.generate(None, analyst, SimpleNamespace(counts=[]), None, "prompt", "passage")


def test_procedure_controls_reject_both_constant_strategies():
    from scripts.generate_unlabeled import controls, qualify

    cases, rows = controls(['a', 'b', 'c', 'd'])
    assert set(cases) == set(rows) and len(cases) == 4
    assert all(c["split"] == "development" for c in cases.values())
    outcomes = ("quoted", "abstained", "abstained", "quoted")
    result = {"rows": {str(i): {"outcome": name} for i, name in enumerate(outcomes)}}
    qualify(result)
    for outcome in ("quoted", "abstained", "prompt_blocked", "unsupported"):
        with pytest.raises(Invalid, match="controls"):
            qualify({"rows": {key: {"outcome": outcome} for key in rows}})

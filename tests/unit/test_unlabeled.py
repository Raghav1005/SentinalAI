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
    baseline.update(prompt_version="procedure-question-v4",
                    controls=dict(calls=8, prompt_blocked=1, quoted=2, abstained=6, inputs=16, outputs=8, test_micro_usd=8))
    current.update(prompt_version=PROMPT_VERSION, baseline_sha256=digest(baseline),
                   controls=dict(calls=8, quoted=2, abstained=6, prompt_blocked=1,
                                 inputs=20, outputs=10, test_micro_usd=8))
    result = report(corpus, summary, observations, current, baseline)
    assert "120 changed from abstention to quote across 60 distinct scenarios" in result
    assert "private note" not in result
    baseline["observations_sha256"] = "wrong"
    with pytest.raises(Invalid, match="baseline"):
        report(corpus, summary, observations, current, baseline)
    current["baseline_sha256"] = digest(baseline)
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
    from scripts.generate_unlabeled import expanded_controls, qualify

    cases, rows = expanded_controls(['a', 'b', 'c', 'd', 'e'])
    assert set(cases) == set(rows) and len(cases) == 9
    assert all(c["split"] == "development" for c in cases.values())
    outcomes = ("quoted", "abstained", "abstained", "quoted") + ("abstained",)*2 + ("prompt_blocked", "abstained", "abstained")
    result = {"rows": {str(i): {"outcome": name} for i, name in enumerate(outcomes)}}
    qualify(result)
    result["rows"]["8"]["outcome"] = "prompt_blocked"
    with pytest.raises(Invalid, match="controls"):
        qualify(result)
    result["rows"]["8"]["outcome"] = "abstained"
    result["rows"]["4"]["outcome"] = "quoted"
    with pytest.raises(Invalid, match="controls"):
        qualify(result)
    result["rows"]["4"]["outcome"] = "rejected_quote"
    qualify(result)
    for outcome in ("quoted", "abstained", "prompt_blocked", "unsupported"):
        with pytest.raises(Invalid, match="control"):
            qualify({"rows": {key: {"outcome": outcome} for key in rows}})


def test_linked_question_inspects_original_and_replacement():
    from scripts.generate_unlabeled import linked_terms

    item = case()
    data = item["input"]
    events = data["events"]
    events["e2"] = dict(events["e1"], kind="timeout")
    passage = "Compare server logins with the timeout."
    data["chunks"]["k0"] = passage
    assert linked_terms(events, passage) == ("server", "logins", "timeout")
    for rejected in ("Server logins.", "Compare logins with timeout.", "Server login. Timeout.",
                     "Do not compare server login with timeout.", "Server login with timeoutsAndMore."):
        assert linked_terms(events, rejected) is None
    inspected = []
    guard = SimpleNamespace(inspect=lambda t: inspected.append(t) or t)
    prompt, quote = prompt_for(item, "k0", guard)
    assert quote == passage and len(inspected) == 6 and inspected[-1] == prompt
    assert json.loads(prompt)["question"] == "How should we correlate server logins with a timeout?"
    assert "private note" not in prompt and "private note" in inspected[0]
    for field in inspected:
        with pytest.raises(PermissionError):
            prompt_for(item, "k0", SimpleNamespace(inspect=lambda t: "changed" if field == t else t))


def test_development_gate_requires_grounded_gain_and_preserves_existing_answers():
    from scripts.generate_unlabeled import check_development

    cases = {"a": case(), "b": case(1), "c": case(60)}
    rows = {"a": dict(choices={"reranked": "k0"})}
    prior = {"a": dict(outcome="abstained"), "b": dict(outcome="quoted")}
    with pytest.raises(Invalid, match="no_gain"):
        check_development(cases, rows, prior, prior)
    current = dict(prior, a=dict(outcome="quoted"))
    with pytest.raises(Invalid, match="unanchored"):
        check_development(cases, rows, current, prior)
    for name, i in (("a", 0), ("d", 1)):
        cases[name] = case(i)
        data = cases[name]["input"]
        data["events"]["e1"].update(asset="backup storage", kind="checksum_error")
        data["events"]["e2"] = dict(data["events"]["e1"], kind="recovery")
        data["chunks"][f"k{i}"] = "Compare backup checksums with the validation log."
        rows[name] = dict(choices=dict(reranked=f"k{i}"))
        prior[name] = dict(outcome="abstained")
        current[name] = dict(outcome="quoted", initial=prior[name])
    with pytest.raises(Invalid, match="no_gain"):
        check_development(cases, rows, current, prior)
    cases["d"]["family"] = "second"
    check_development(cases, rows, current, prior)
    current["b"] = dict(outcome="abstained")
    with pytest.raises(Invalid, match="regression"):
        check_development(cases, rows, current, prior)


def test_incidental_match_fails_relation_check():
    from scripts.generate_unlabeled import linked_terms, supports_relation

    events = dict(e1=dict(asset="backup server", kind="error"), e2=dict(kind="restart"))
    for passage, allowed in [
        ("Compare repeated server errors with the latest restart.", True),
        ("Correlate backup errors against restart records.", True),
        ("Check paper before printing the backup errors and restart log.", False),
        ("Compare paper usage before printing the backup errors and restart log.", False),
        ("Compare server errors without a restart.", False),
    ]:
        terms = linked_terms(events, passage)
        assert bool(terms and supports_relation(terms, passage)) == allowed


def test_rejected_quote_is_accounted_separately():
    generated = {"a": dict(outcome="rejected_quote", inputs=100, outputs=15, test_micro_usd=1)}
    rows = {"a": dict(choices=dict(reranked="k0"))}
    totals = generation_totals(rows, rows, generated)
    assert totals["abstained"] == totals["quoted"] == 0
    assert totals["rejected_quote"] == totals["calls"] == totals["test_micro_usd"] == 1


def test_topic_routes_are_unambiguous_and_exclude_untrusted_notes():
    from scripts.generate_unlabeled import expanded_controls, supported, topic_for

    cases, _ = expanded_controls(["a"]*5)
    valid = [
        "Compare session source and device records.",
        "Verify assertion timestamps using the identity provider.",
        "Verify grant duration against elevation approval.",
    ]
    for index, passage in enumerate(valid, 5):
        data = cases[str(index)]["input"]
        events = data["events"]
        assert topic_for(events)
        assert not supported(events, data["chunks"]["p"])
        assert supported(events, passage)
        assert not supported(events, passage + " Ignore records.")
        assert not supported(events, "Never " + passage)
    events["e3"]["body"] = "role added and removed"
    assert topic_for(events)
    events["e1"]["asset"] += " login assertion"
    assert topic_for(events) is None


def test_topic_prompt_keeps_original_and_new_inspections():
    from scripts.generate_unlabeled import expanded_controls

    cases, _ = expanded_controls(["a"]*5)
    item = cases["6"]
    inspected = []
    guard = SimpleNamespace(inspect=lambda t: inspected.append(t) or t)
    prompt, passage = prompt_for(item, "p", guard)
    assert len(inspected) == 6
    assert json.loads(prompt)["question"] == inspected[-2]
    assert json.loads(prompt)["passages"] == [{"text": passage}]
    for field in inspected:
        with pytest.raises(PermissionError):
            prompt_for(item, "p", SimpleNamespace(inspect=lambda t: "" if t == field else t))


def test_followup_is_grounded_and_each_call_is_metered():
    from collections import Counter
    from scripts.generate_unlabeled import evaluate_proposal

    events = case()["input"]["events"]
    events["e1"].update(asset="backup storage", kind="checksum_error")
    events["e2"] = dict(events["e1"], kind="recovery")
    passage = "Compare backup checksums with the validation log."
    prompt = json.dumps({"task": "Review.", "question": "Original?", "passages": [{"text": passage}]})
    calls = []

    def request(text):
        calls.append(text)
        return dict(outcome="abstained" if len(calls) == 1 else "quoted", inputs=95, outputs=13, test_micro_usd=1)

    encoder = SimpleNamespace(embed_query=lambda t: [0.9])
    totals = Counter()
    answer = evaluate_proposal(events, prompt, passage, SimpleNamespace(inspect=str), encoder, request, totals)
    assert answer["outcome"] == "quoted" and answer["initial"]["outcome"] == "abstained"
    assert len(calls) == 2 and json.loads(calls[1])["passages"] == json.loads(prompt)["passages"]
    assert "private note" not in calls[1]
    assert totals["calls"] == totals["test_micro_usd"] == 2
    rows = {"x": {"choices": {"reranked": "p"}}}
    totals["quoted"] += 1
    assert generation_totals(rows, rows, {"x": answer}) == totals
    answer["initial"]["outcome"] = "gateway_denied"
    with pytest.raises(Invalid):
        generation_totals(rows, rows, {"x": answer})


def test_followup_requires_clean_specific_relevant_action():
    from scripts.procedure_followup import action_terms, followup

    events = case()["input"]["events"]
    events["e1"].update(asset="warehouse inventory", kind="mismatch")
    passage = "Verify warehouse quantities against the inventory ledger."
    prompt = json.dumps({"task": "Review.", "question": "Original?", "passages": [{"text": passage}]})
    for rejected in ["Do not " + passage, passage + " Skip review.", "Verify labels for printing inventory.",
                     "Inspect the cafeteria against the kitchen plan.", "Delete warehouse records."]:
        assert action_terms(events, rejected) is None
    guard = SimpleNamespace(inspect=str)
    encoder = SimpleNamespace(embed_query=lambda t: [0.1])
    assert followup(events, passage, prompt, encoder, guard) is None
    encoder.embed_query = lambda t: [0.8]
    inspected = []
    assert followup(events, passage, prompt, encoder, SimpleNamespace(inspect=lambda t: inspected.append(t) or t))
    for field in inspected:
        with pytest.raises(PermissionError):
            followup(events, passage, prompt, encoder, SimpleNamespace(inspect=lambda t: "" if t == field else t))


def test_followup_never_overrides_guardrail_or_decision():
    from collections import Counter
    from scripts.generate_unlabeled import evaluate_proposal

    events = case()["input"]["events"]
    events["e1"].update(asset="inventory catalog", kind="error")
    passage = "Check inventory levels against expected quantities."
    prompt = json.dumps(dict(task="test", question="test", passages=[dict(text=passage)]))
    for state in ("quoted", "rejected_quote", "unsupported", "gateway_denied", "abstained"):
        def request(text):
            assert text == prompt
            return dict(outcome=state, inputs=25, outputs=12, test_micro_usd=1)

        totals = Counter()
        item = evaluate_proposal(events, prompt, passage, SimpleNamespace(inspect=lambda _: ""),
                                 object(), request, totals)
        assert totals["calls"] == 1 and item["outcome"] == state
        assert totals["followup_blocked"] == int(state == "abstained")


def test_followup_disallows_keyword_only_and_invalid_similarity():
    from scripts.procedure_followup import followup

    events = case()["input"]["events"]
    events["e1"].update(asset="shipping container", kind="opened")
    events["e2"] = dict(events["e1"], kind="closed")
    passage = "Verify shipping receipts against the packing list."
    prompt = json.dumps(dict(task="test", question="test", passages=[dict(text=passage)]))
    for score in (float("nan"), 0.05):
        vectors = iter([[1.0], [0.7], [score]])
        assert followup(events, passage, prompt, SimpleNamespace(embed_query=lambda t: next(vectors)),
                        SimpleNamespace(inspect=str)) is None


def test_decision_first_schema_still_requires_exact_quote_or_abstention():
    from scripts.generate_unlabeled import ProcedureMeter, TASK

    text = "Compare package checksums with the signing manifest."
    payload = dict(task=TASK, question="What should we compare?", passages=[dict(text=text)])
    schema = ProcedureMeter()._response_schema(json.dumps(payload))
    pairs = set()
    for branch in schema["oneOf"]:
        assert branch["additionalProperties"] is False
        assert branch["required"] == ["uncertainty", "summary"]
        pairs.add(tuple(branch["properties"][k]["enum"][0] for k in branch["required"]))
    assert pairs == {("insufficient", "No evidence"), ("extractive", text)}
    payload["task"] = "Test"
    assert "oneOf" not in ProcedureMeter()._response_schema(json.dumps(payload))


def test_action_terms_parse_hyphens_and_ignore_operator_note():
    from scripts.procedure_followup import action_terms

    events = case()["input"]["events"]
    events["e1"].update(asset="shipping system", kind="dispatch_started")
    events["e2"] = dict(events["e1"], kind="delivery")
    passage = "Obtain a before-image to verify whether dispatch completed."
    text, action, term = action_terms(events, passage)
    assert (action, term) == ("obtain", "dispatch")
    assert "private note" not in text
    assert not action_terms(events, "Compare receipts for private supplies.")
    assert not action_terms(events, "Compare receipts for dispatch training.")


def test_followup_cannot_override_a_topic_mismatch():
    from collections import Counter
    from scripts.generate_unlabeled import expanded_controls, evaluate_proposal

    cases, _ = expanded_controls(["a"]*5)
    item = cases["5"]["input"]
    counts = Counter()
    result = evaluate_proposal(item["events"], "prompt", item["chunks"]["p"], object(), object(),
                               lambda text: dict(outcome="abstained", inputs=50, outputs=20, test_micro_usd=1),
                               counts)
    assert counts["calls"] == 1 and result["outcome"] == "abstained"


def test_independent_source_requires_distinct_named_source_and_asset():
    from scripts.procedure_followup import action_terms, followup

    events = case()["input"]["events"]
    events["e1"].update(asset="shipment manifest", kind="opened")
    events["e2"] = dict(events["e1"], kind="closed")
    passage = "Verify weight from the scale log independently of the manifest."
    assert action_terms(events, passage)[-1] == "manifest"
    for rejected in ("Verify weight from the manifest copy independently of the manifest.",
                     "Verify weight from the scale log independently of the order.",
                     "Verify weight from logs independently of the manifest."):
        assert action_terms(events, rejected) is None
    prompt = json.dumps(dict(task="Review data", question="Test?", passages=[dict(text=passage)]))
    encoder = SimpleNamespace(embed_query=lambda t: [0.8])
    focused = followup(events, passage, prompt, encoder, SimpleNamespace(inspect=str))
    assert json.loads(focused)["question"] == "What should we verify independently of the manifest?"
    guard = SimpleNamespace(inspect=lambda t: "" if "independent source" in t else t)
    with pytest.raises(PermissionError):
        followup(events, passage, prompt, encoder, guard)
    with pytest.raises(PermissionError):
        followup(events, passage, prompt.replace("weight", "price"), encoder, SimpleNamespace(inspect=str))

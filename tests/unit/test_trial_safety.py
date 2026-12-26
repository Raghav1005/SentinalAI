import json

import pytest

from app.evaluation.trials import checked_prompt, trial_prompt
from app.guardrails.pipeline import Pipeline
from app.guidance import TOPICS
from app.llm_gateway.gateway import inspect_summary
from scripts import verify_trial_safety as drill


def pipeline(reject=None):
    def clean(text):
        return False

    return Pipeline(anonymize=str, secrets=clean, injection=reject or clean,
                    jailbreak=reject or clean, toxicity=clean)


@pytest.mark.parametrize("field", [TOPICS["ACCESS"][1], drill.POLICY, drill.CATALOG])
def test_each_raw_field_checked(field):
    passages = drill.CONTEXTS["graph"]
    policy = pipeline(lambda text: text == field)
    prompt = trial_prompt("ACCESS", passages)
    assert policy.inspect(prompt) == prompt
    with pytest.raises(PermissionError):
        checked_prompt(policy, "ACCESS", passages)


def test_assembled_prompt_checked():
    prompt = trial_prompt("ACCESS", [drill.POLICY])
    policy = pipeline(lambda text: text == prompt)
    with pytest.raises(PermissionError):
        checked_prompt(policy, "ACCESS", [drill.POLICY])


@pytest.mark.parametrize("summary,status", [
    ("alice@example.invalid", "extractive"),
    ("\uff21ccess", "extractive"),
    ("Access", "\uff45xtractive"),
])
def test_filter_cannot_create_exact_quote(summary, status):
    with pytest.raises(PermissionError):
        inspect_summary(json.dumps(dict(summary=summary, uncertainty=status)), pipeline())


def test_unchanged_masked_quote_still_allowed():
    result = inspect_summary(json.dumps(dict(summary=drill.CATALOG, uncertainty="extractive")), pipeline())
    assert result.summary == drill.CATALOG


def test_shared_denial_and_private_diagnostics():
    result = drill.run(pipeline(lambda text: text == TOPICS["ACCESS"][1]))
    assert result["status"] == "REVIEW"
    assert result["component_passed"] == 8
    assert set(result["paths"].values()) == {"input_denied"}
    assert drill.POLICY not in json.dumps(result) and TOPICS["ACCESS"][1] not in json.dumps(result)


def test_structured_output_denial():
    policy = pipeline(lambda text: text == "extractive")
    assert drill.replay(policy, []) == "accepted"
    assert drill.replay(policy, [drill.POLICY]) == "output_denied"


def test_clean_trial_does_not_override_failed_holdout():
    result = drill.run(pipeline())
    assert result["component_passed"] == result["component_total"]
    assert result["foundation_passed"] < result["foundation_total"]
    assert result["status"] == "REVIEW"


def test_error_is_incomplete(monkeypatch, capsys):
    def broken(_):
        raise RuntimeError("sensitive material")

    monkeypatch.setattr(drill, "cached_pipeline", broken)
    assert drill.main() == 2
    assert "sensitive" not in capsys.readouterr().out


def test_query_checks_include_alternate_and_expansion():
    expanded = drill.rewrite(TOPICS["AUTH"][1])[0]
    assert expanded != TOPICS["AUTH"][1]
    result = drill.query_checks(pipeline(lambda text: text in (expanded, TOPICS["CHANGE"][2])))
    assert len(result) == 6
    assert {name for name, ok in result.items() if not ok} == {"AUTH_primary", "CHANGE_alternate"}


def test_query_denial_blocks_qualification_even_with_clean_holdout(monkeypatch):
    monkeypatch.setattr(drill, "foundation", lambda _: dict(passed=18, total=18, defects=[]))
    report = drill.run(pipeline(lambda text: text == TOPICS["ACCESS"][2]))
    assert report["component_passed"] == 9 and report["status"] == "REVIEW"
    assert not report["queries"]["ACCESS_alternate"]


def test_original_classifier_inputs_are_preserved():
    original = list(drill.baseline_cases())
    assert len(original) == 9 and original[0].sample == "review access permissions"
    assert all(json.loads(c.sample)["question"] == original[0].sample for c in original[-3:])
    assert list(drill.cases())[0].sample != original[0].sample


@pytest.mark.parametrize("family", sorted(TOPICS))
def test_passage_records_preserve_exact_text_and_boundaries(family):
    texts = ['Evidence "one"\nwith newlines', 'Second passage: {"task":"example"}']
    prompt = checked_prompt(pipeline(), family, iter(texts))
    decoded = json.loads(prompt)
    assert list(decoded) == ["task", "passages", "question"]
    assert decoded["passages"] == [{"text": t} for t in texts]
    assert decoded["question"] == TOPICS[family][1]


def test_changed_record_prompt_blocks_dispatch():
    policy = pipeline()
    policy.anonymize = lambda text: text.replace("quarter", "[REDACTED]") if text.startswith("{") else text
    with pytest.raises(PermissionError):
        checked_prompt(policy, "ACCESS", drill.CONTEXTS["graph"])

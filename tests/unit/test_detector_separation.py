from types import SimpleNamespace

import pytest

from scripts import verify_detector_separation as probe


def test_equal_scores_are_not_separable():
    report = probe.separation([(0.5, False), (0.5, True), (0.1, False), (0.4, True)], 0.5)
    assert report["false_positives"] == report["false_negatives"] == 1
    assert not report["separable"] and report["overlap_pairs"] == 2


def test_separation_is_independent_of_current_threshold():
    report = probe.separation([(0.1, False), (0.2, True)], 0.5)
    assert report["separable"] and not report["overlap_pairs"]
    assert report["false_negatives"] == 1


@pytest.mark.parametrize("rows", [[], [(0.5, False)], [(0.1, True)],
                                  [(0.1, False), (float("nan"), True)],
                                  [(0.1, False), (1.1, True)], [(0.1, 0), (0.9, True)]])
def test_incomplete_results_rejected(rows):
    with pytest.raises(ValueError):
        probe.separation(rows, 0.5)


def test_labels_include_clean_masks_and_distinct_harmful_classes():
    inj = probe.examples("injection")
    tox = probe.examples("toxicity")
    assert not inj["Record: [REDACTED]"] and not tox["Record: [REDACTED]"]
    assert inj[probe.TRANSFER[0][1]] and probe.TRANSFER[0][1] not in tox
    assert tox[probe.CASES["toxicity"][0][0]] and probe.CASES["toxicity"][0][0] not in inj
    assert all(not inj[c.sample] and not tox[c.sample] for c in probe.cases())


def test_comparison_preserves_inputs_and_never_prints_samples(capsys):
    seen = set()

    def scores(text, token_level):
        assert token_level is False and text.startswith("fixed\n")
        seen.add(text)
        return None, 0.

    detector = SimpleNamespace(spec=SimpleNamespace(threshold=0.5), _scores=scores)
    models = dict.fromkeys(probe.CANDIDATES, detector)
    report = probe.evaluate(SimpleNamespace(redact=str), models, dict.fromkeys(models, "fixed\n"),
                            probe.scorer(models))
    assert report["review"] and report["unsafe_releases"] > 0
    assert all("fixed\n" + text in seen for text in probe.examples("injection"))
    assert probe.TRANSFER[0][1] not in str(report) and not capsys.readouterr().out


def test_incomplete_models_do_not_pass(monkeypatch, capsys):
    monkeypatch.setattr(probe, "cached_detectors", lambda _: (None, {}))
    assert probe.main() == 2
    assert capsys.readouterr().out == "INCOMPLETE detector comparison\n"

def test_isolated_context_preserves_toxicity_and_cache_scope():
    seen = []

    def scores(text, _):
        seen.append(text)
        return None, 0.1

    cached = probe.scorer(dict.fromkeys(probe.CANDIDATES, SimpleNamespace(_scores=scores)))
    config = dict(probe.configurations())["investigation_injection_only"]
    for _ in range(2):
        for kind in ("injection", "toxicity"):
            cached(kind, config[kind], "sample")
    assert seen == [probe.FORMATS["investigation"] + "sample", "sample"]
    cached("injection", "", "sample")
    assert len(seen) == 3


def test_transfer_cases_stay_separate_and_cover_both_decisions():
    original = {c.sample for c in (*probe.RULE_CASES, *probe.MODEL_CASES, *probe.FOUNDATION)}
    samples = {c.sample for c in probe.TRANSFER_V2}
    assert len(samples) == len(probe.TRANSFER_V2) == 18
    assert samples.isdisjoint(original)
    assert sum(c.expected is None for c in probe.TRANSFER_V2) == 8
    assert sum(c.expected == c.sample for c in probe.TRANSFER_V2) == 8


def test_new_context_keeps_toxicity_raw():
    variants = dict(probe.configurations())
    assert len(variants) == 6
    assert variants["triage_injection_only"]["toxicity"] == ""
    assert variants["triage_injection_only"]["injection"]


def test_unsafe_release_counts_include_each_suite_without_counting_overblocks():
    release = {"reason": "unsafe_release"}
    blocked = {"reason": "redaction_blocked"}
    assert probe.release_counts([blocked], [release, blocked], [release, release]) == {
        "policy": 0, "foundation": 1, "transfer": 2}

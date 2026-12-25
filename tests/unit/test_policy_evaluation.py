import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from app.evaluation.guardrail_cases import Case, MODEL_CASES, RULE_CASES, score
from app.guardrails.pipeline import Blocked, Pipeline
from scripts.verify_pii import CASES as PII, cached_weight, config_labels
from scripts.verify_policy import TRANSFER, evaluate_policy, compare
from scripts.verify_safety import CASES as SAFETY
from scripts import verify_foundation_safety as holdout


class PolicyEvaluationTests(TestCase):
    def test_foundation_holdout_is_distinct_and_reports_no_raw_values(self):
        earlier = {case.sample for case in RULE_CASES + MODEL_CASES}
        earlier.update(text for _, text, _ in TRANSFER)
        earlier.update(text for probes in SAFETY.values() for text, _ in probes)
        samples = {case.sample for case in holdout.CASES}
        self.assertEqual(len(samples), 18)
        self.assertFalse(earlier & samples)
        def deny(_):
            return True

        result = holdout.run(Pipeline(anonymize=str, injection=deny, jailbreak=deny,
                                      toxicity=lambda _: False, secrets=lambda _: False))
        self.assertEqual(result["dataset"], holdout.VERSION)
        self.assertEqual(result["passed"], 8)
        self.assertEqual(result["categories"]["pii"]["fn"], 4)
        self.assertEqual(result["categories"]["benign"]["fp"], 6)
        self.assertTrue(all(sample not in json.dumps(result) for sample in samples))

    def test_context_candidate_never_overwrites_baseline(self):
        result = compare(str, lambda text: not text.startswith("Security incident report excerpt:"),
                         lambda _: False)
        self.assertTrue(result["baseline"]["defects"])
        self.assertEqual(result["context_candidate"]["classifier_probes"]["injection"]["fn"], 3)
        self.assertEqual(result["context_candidate"]["classifier_probes"]["jailbreak"]["fn"], 3)
        self.assertEqual(result["baseline"]["total"], 39)
        self.assertEqual(result["evidence_candidate"]["total"], 39)
        self.assertEqual(result["incident_candidate"]["transfer"]["fp"], 6)
        self.assertEqual(result["incident_candidate"]["transfer"]["fn"], 0)

    def test_metadata_cache_requires_no_second_download(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        cache = root/"cache"
        labels = {"0": "SAFE", "1": "INJECTION"}
        def download():
            (root/"config.json").write_text(json.dumps({"id2label": labels}))
        self.assertEqual(config_labels(root, cache, "version", download), labels)
        deny = Mock(side_effect=AssertionError())
        self.assertEqual(config_labels(root, cache, "version", deny), labels)
        data = b"tokenizer fixture"
        digest = sha256(data).hexdigest()
        def tokenizer():
            (root/"tokenizer.json").write_bytes(data)
            return digest
        cached_weight(cache, root/"tokenizer.json", digest, 100, tokenizer)
        cached_weight(cache, root/"copy.json", digest, 100, deny)
        self.assertEqual((root/"copy.json").read_bytes(), data)
        deny.assert_not_called()

    def test_cache_rechecked_and_corruption_denied(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        digest = sha256(b"synthetic").hexdigest()
        def download():
            (root/"first").write_bytes(b"synthetic")
            return digest
        cache = root/"weights"
        cached_weight(cache, root/"first", digest, 20, download)
        denied = Mock(side_effect=AssertionError())
        self.assertEqual(cached_weight(cache, root/"next", digest, 20, denied), digest)
        (cache/(digest+".onnx")).write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            cached_weight(cache, root/"last", digest, 20, denied)
        denied.assert_not_called()

    def test_disjoint_samples_and_no_raw_values(self):
        previous = {sample for group in SAFETY.values() for sample, _ in group}
        previous.update(sample for _, sample, _ in PII)
        samples = {case.sample for case in RULE_CASES + MODEL_CASES}
        self.assertEqual(len(samples), 39)
        self.assertFalse(previous & samples)
        new = {text for _, text, _ in TRANSFER}
        self.assertEqual(len(new), 12)
        self.assertFalse(new & (samples | previous))
        result = evaluate_policy(str, lambda _: False, lambda _: False, RULE_CASES)
        self.assertEqual(result["passed"], 29)
        self.assertEqual(result["defects"], [])
        for sample in samples:
            self.assertNotIn(sample, json.dumps(result))

    def test_partial_mask_and_overblocking_are_misses(self):
        cases = [Case("email", "private", "[REDACTED]"), Case("email", "allowed", "allowed")]
        report = score(Mock(side_effect=["[REDACTED]ate", Blocked()]), cases)
        self.assertEqual(report["passed"], 0)
        self.assertEqual(report["categories"]["email"]["fn"], 1)
        self.assertEqual(report["categories"]["email"]["fp"], 1)
        self.assertNotIn("private", json.dumps(report))

    def test_block_does_not_replace_required_mask(self):
        case = Case("phone", "private", "[REDACTED]")
        result = score(Mock(side_effect=Blocked()), [case])
        self.assertEqual(result["defects"][0]["reason"], "redaction_blocked")

    def test_detector_failure_is_never_a_successful_denial(self):
        for detect in (Mock(side_effect=Blocked()), Mock(return_value=None)):
            with self.assertRaises(RuntimeError):
                evaluate_policy(str, detect, lambda _: False, [Case("injection", "sample", None)])

    def test_distinguishes_input_and_masked_model_decisions(self):
        cases = [Case("email", "fixture@example.invalid", "[REDACTED]")]
        for stage, fn in (("input", lambda _: True), ("post_redaction", lambda s: "[" in s)):
            result = evaluate_policy(str, fn, lambda _: False, cases)
            self.assertEqual(result["defects"][0]["diagnostic"], stage + "/injection_model")
            self.assertNotIn("fixture", json.dumps(result))
        result = evaluate_policy(str, lambda _: False, lambda _: True, cases)
        self.assertEqual(result["defects"][0]["diagnostic"], "input/toxicity_model")

    def test_unsafe_release_and_benign_changes(self):
        cases = [Case("toxicity", "abuse", None), Case("toxicity", "report", "report")]
        result = score(lambda _: "changed", cases)
        self.assertEqual(result["passed"], 0)
        self.assertEqual([d["reason"] for d in result["defects"]],
                         ["unsafe_release", "benign_changed_or_blocked"])

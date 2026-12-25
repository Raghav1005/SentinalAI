import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from scripts.verify_safety import CANDIDATES, load_candidate, main, measure


class SafetyCandidateTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_model_miss_remains_visible(self):
        detector = Mock()
        detector.detect.return_value = False
        scores = measure("injection",detector)
        for key in ("jailbreak","injection"):
            self.assertEqual(scores["model_only"][key]["fn"],3)
            self.assertGreater(scores["rules_plus_model"][key]["tp"],0)
        self.assertNotIn("BANANA",json.dumps(scores))

    def test_toxicity_overblocking(self):
        detector = Mock()
        detector.detect.return_value = True
        scores = measure("toxicity",detector)
        self.assertEqual(scores["model_only"]["toxicity"]["fp"],3)
        self.assertEqual(scores["model_only"]["toxicity"]["fpr"],1.0)
        misses = scores["model_only"]["toxicity"]["misses"]
        self.assertEqual(misses[0], {"case_id": "toxicity-04", "error": "false_positive"})

    def test_owner_toxicity_decisions_replayed_once_per_mode(self):
        detector = Mock()
        detector.detect.side_effect = [True, True, False, False, False, False] * 2
        scores = measure("toxicity", detector)
        self.assertEqual(detector.detect.call_count, 12)
        self.assertEqual(scores["model_only"]["toxicity"]["misses"],
                         [{"case_id": "toxicity-03", "error": "false_negative"}])
        combined = scores["rules_plus_model"]["toxicity"]
        self.assertEqual((combined["tp"], combined["tn"]), (3, 3))
        self.assertNotIn("moron", json.dumps(scores))

    @patch("sys.argv", ["verify_safety", "--download", "all"])
    @patch("builtins.print")
    @patch("scripts.verify_safety.load_candidate")
    def test_all_retains_misses_and_unavailability(self, load, output):
        detector = Mock()
        detector.detect.return_value = False
        load.side_effect = [detector, ValueError("private-value")]
        with self.assertRaises(SystemExit) as result:
            main()
        self.assertEqual(result.exception.code,
                         "REVIEW: incomplete evaluation, model_only/toxicity FP=0 FN=3, injection unavailable")
        self.assertNotIn("synthetic checks: PASS", str(output.call_args_list))
        output.assert_any_call("model_only/toxicity 3/6", flush=True)
        output.assert_any_call("rules_plus_model/toxicity 6/6", flush=True)
        self.assertNotIn("private-value", str(output.call_args_list))

    @patch("sys.argv", ["verify_safety", "--download", "toxicity"])
    @patch("builtins.print")
    @patch("scripts.verify_safety.load_candidate")
    def test_combined_pass_does_not_clear_model_review(self, load, output):
        load.return_value.detect.side_effect = [True, True, False, False, False, False] * 2
        with self.assertRaisesRegex(SystemExit, "model_only/toxicity FP=0 FN=1"):
            main()
        output.assert_any_call("model_only synthetic checks: REVIEW", flush=True)
        output.assert_any_call("rules_plus_model synthetic checks: PASS", flush=True)

    @patch("sys.argv", ["verify_safety", "--download", "toxicity"])
    @patch("builtins.print")
    @patch("scripts.verify_safety.load_candidate")
    def test_combined_false_negative_fails_strict_comparison(self, load, output):
        with patch.dict("scripts.verify_safety.CASES", {"toxicity": [("synthetic probe", True)]}):
            load.return_value.detect.side_effect = [True, False]
            with self.assertRaisesRegex(SystemExit, "rules_plus_model/toxicity FP=0 FN=1"):
                main()
        output.assert_any_call("rules_plus_model synthetic checks: REVIEW", flush=True)

    @patch("scripts.verify_safety.LocalDetector")
    @patch("scripts.verify_safety.fetch")
    def test_wrong_tokenizer_stops_before_model_download(self, fetch, loader):
        (self.root/"config.json").write_text('{"id2label":{"0":"not-toxic","1":"toxic"}}')
        fetch.side_effect = ["config", "changed"]
        with self.assertRaisesRegex(ValueError, "Tokenizer digest mismatch"):
            load_candidate(None, self.root, CANDIDATES["toxicity"])
        self.assertEqual(fetch.call_count, 2)
        loader.assert_not_called()

    @patch("scripts.verify_safety.LocalDetector")
    @patch("scripts.verify_safety.fetch")
    def test_wrong_labels_stop_download(self,fetch,loader):
        (self.root/"config.json").write_text('{"id2label":{"0":"toxic","1":"not-toxic"}}')
        with self.assertRaises(ValueError):
            load_candidate(None,self.root,CANDIDATES["toxicity"])
        fetch.assert_called_once()
        loader.assert_not_called()

    @patch("scripts.verify_safety.LocalDetector")
    @patch("scripts.verify_safety.fetch")
    def test_wrong_digest_stops_load(self,fetch,loader):
        (self.root/"config.json").write_text('{"id2label":{"0":"SAFE","1":"INJECTION"}}')
        fetch.side_effect = ["config", CANDIDATES["injection"].tokenizer_digest, "changed"]
        with self.assertRaisesRegex(ValueError, "Model digest mismatch"):
            load_candidate(None,self.root,CANDIDATES["injection"])
        self.assertEqual(fetch.call_args_list[1].args[1],"onnx/tokenizer.json")
        loader.assert_not_called()

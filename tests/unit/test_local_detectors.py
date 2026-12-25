from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch
from importlib.util import find_spec

from app.guardrails.local import DetectorSpec, LocalDetector, local_pipeline
from app.guardrails.pipeline import Blocked


@skipUnless(all(find_spec(p) for p in ("numpy","tokenizers","onnxruntime")),
            "Install the guardrails extra for native adapter tests")
class DetectorTests(TestCase):
    def setUp(self):
        import numpy as np
        from tokenizers import Tokenizer, models, pre_tokenizers
        self.np = np
        root = Path(self.enterContext(TemporaryDirectory()))
        tokenizer = Tokenizer(models.WordLevel({"[UNK]":0,"user":1,"Alice":2},unk_token="[UNK]"))
        tokenizer.pre_tokenizer = pre_tokenizers.Whitespace()
        tokenizer.enable_truncation(max_length=1)
        tok = root/"tokenizer.json"
        tokenizer.save(str(tok))
        model = root/"fixture.onnx"
        model.write_bytes(b"test fixture only")
        self.spec = DetectorSpec(model,sha256(model.read_bytes()).hexdigest(),tok,
            sha256(tok.read_bytes()).hexdigest(),("BLOCK","SAFE"),"SAFE",0.5,4)
        self.factory = self.enterContext(patch("onnxruntime.InferenceSession"))
        self.session = self.factory.return_value
        self.session.get_inputs.return_value = [SimpleNamespace(name="input_ids")]
        self.session.get_outputs.return_value = [SimpleNamespace(name="logits")]

    def test_modified_artifacts_rejected_before_inference(self):
        for field in ("model_sha256","tokenizer_sha256"):
            with self.assertRaises(ValueError):
                LocalDetector(replace(self.spec,**{field:"0"*64}))
        self.factory.assert_not_called()

    def test_offsets_and_label_order(self):
        detector = LocalDetector(self.spec)
        self.session.run.return_value = [self.np.array([[[0.,8.],[9.,0.]]])]
        self.assertEqual(detector.redact("user Alice"),"user [REDACTED]")
        self.session.run.return_value = [self.np.array([[0.,8.]])]
        self.assertIs(detector.detect("user"),False)
        self.session.run.return_value = [self.np.array([[8.,0.]])]
        self.assertIs(detector.detect("user"),True)

    def test_no_silent_truncation(self):
        with self.assertRaises(Blocked):
            LocalDetector(self.spec).detect("user user user user Alice")
        self.session.run.assert_not_called()

    def test_single_mask_for_contiguous_words_only(self):
        detector = LocalDetector(self.spec)
        flagged, safe = [9., 0.], [0., 9.]
        self.session.run.return_value = [self.np.array([[flagged, flagged]])]
        self.assertEqual(detector.redact("Alice Smith"), "[REDACTED]")
        self.assertEqual(detector.redact("Alice\nSmith"), "[REDACTED]\n[REDACTED]")
        self.session.run.return_value = [self.np.array([[flagged, safe, flagged]])]
        self.assertEqual(detector.redact("Alice and Smith"), "[REDACTED] and [REDACTED]")
        self.assertEqual(detector.redact("Alice, Smith"), "[REDACTED], [REDACTED]")

    def test_invalid_output_denied(self):
        detector = LocalDetector(self.spec)
        for output in ([[0.,float("nan")]],[[0.,1.,2.]],[[float("inf"),0.]]):
            self.session.run.return_value = [self.np.array(output)]
            with self.assertRaises(Blocked):
                detector.detect("user")

    def test_classifier_failure_does_not_echo_input(self):
        pipeline = local_pipeline(pii=self.spec,injection=self.spec,
                                  jailbreak=self.spec,toxicity=self.spec)
        self.session.run.side_effect = RuntimeError("private-value")
        with self.assertRaises(Blocked) as raised:
            pipeline.inspect("private-value")
        self.assertNotIn("private-value",str(raised.exception))

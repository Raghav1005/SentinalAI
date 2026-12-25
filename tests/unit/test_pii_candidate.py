from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

import httpx

from scripts.verify_pii import fetch, measure, verify, REVISION
from app.guardrails.pipeline import Blocked, redact_pii


class CandidateTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def client(self, handler):
        return self.enterContext(httpx.Client(transport=httpx.MockTransport(handler)))

    def test_only_pinned_request(self):
        def respond(request):
            self.assertIn(REVISION,request.url.path)
            self.assertNotIn("authorization",request.headers)
            self.assertEqual(request.content,b"")
            return httpx.Response(200,content=b"public")
        target = self.root/"file"
        fetch(self.client(respond),"config.json",target)
        self.assertEqual(target.read_bytes(),b"public")

    def test_redirect_refused(self):
        handler = Mock(return_value=httpx.Response(302,headers={"location":"https://other.invalid/a"}))
        with self.assertRaises(ValueError):
            fetch(self.client(handler),"config.json",self.root/"file")
        handler.assert_called_once()

    def test_wrong_weights_never_loaded(self):
        with patch("scripts.verify_pii.LocalDetector") as loader, self.assertRaises(ValueError):
            verify(self.root,self.client(lambda r:httpx.Response(200,content=b"wrong")))
        loader.assert_not_called()

    def test_misses_are_reported_without_text(self):
        scores = measure(Mock(redact=lambda text:text))
        self.assertEqual([s["passed"] for s in scores],[False,False,False,True,True])
        self.assertNotIn("Alice",str(scores))

    def test_combined_email_protection_does_not_hide_model_miss(self):
        detector = Mock()
        detector.redact.side_effect = lambda text: text
        self.assertEqual(measure(detector)[1]["reason"], "no_redaction")
        detector.reset_mock()
        scores = measure(detector, combined=True)
        self.assertEqual([row["passed"] for row in scores],[False,True,True,True,True])
        self.assertEqual(detector.redact.call_args_list[1].args,
                         ("Send it to [REDACTED] please.",))
        self.assertNotIn("alex",str(scores))

    def test_partial_email_rejected(self):
        detector = Mock(redact=lambda text:text.replace("alex@example", "[REDACTED]"))
        self.assertEqual(measure(detector)[1]["reason"],"partial_redaction")

    def test_variants_and_multiple_addresses(self):
        for address in ("alex@example.invalid","alex+soc@site.example.invalid",
                        "alex＠example.invalid","o'neil@example.invalid","a%b@example.invalid"):
            text = f"To {address}, cc team@example.invalid."
            self.assertEqual(redact_pii(text,lambda x:x),"To [REDACTED], cc [REDACTED].")

    def test_missing_or_invalid_detector_output_blocks(self):
        for output in (None, "", "new@example.invalid", "hidden\x00value"):
            with self.assertRaises(Blocked):
                redact_pii("alex@example.invalid",lambda _:output)

    def test_pinned_tokenizer_mismatch_stops_before_inference(self):
        from scripts.verify_pii import MODEL_HASH
        with (patch("scripts.verify_pii.fetch",side_effect=[MODEL_HASH,"changed","unused"]),
              patch("scripts.verify_pii.LocalDetector") as loader,
              self.assertRaisesRegex(ValueError,"tokenizer")):
            verify(self.root,None)
        loader.assert_not_called()

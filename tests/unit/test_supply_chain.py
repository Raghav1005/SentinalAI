from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from packaging.tags import Tag

from scripts.verify_supply_chain import dependencies, images, release, scan


class SupplyChainTests(TestCase):
    def setUp(self):
        self.target = Path(self.enterContext(TemporaryDirectory())) / "candidate.lock"
        self.tags = {Tag("py3", "none", "any"): 0}
        self.wheel = dict(filename="sample-1.0-py3-none-any.whl", packagetype="bdist_wheel",
                          yanked=False, digests={"sha256": "a"*64})
        self.data = dict(info=dict(name="sample", version="1.0"),
                         vulnerabilities=[], urls=[self.wheel])
        self.client = Mock()
        self.client.get.return_value.json.return_value = self.data

    def check(self):
        return dependencies(self.client, {"sample": "1.0"}, self.tags, self.target)

    def test_bad_artifacts(self):
        for item in (dict(yanked=True), dict(digests={"sha256": "bad"}),
                     dict(filename="sample-1.0-cp312-cp312-win_amd64.whl"),
                     dict(filename="other-1.0-py3-none-any.whl")):
            with self.assertRaises(ValueError):
                release(dict(self.data, urls=[self.wheel | item]), "sample", "1.0", self.tags)

    @patch("scripts.verify_supply_chain.subprocess.run")
    def test_no_lock_on_finding_or_incomplete_data(self, run):
        self.data["vulnerabilities"] = [{"id": "PYSEC-2026-1"}]
        self.assertFalse(self.check())
        del self.data["vulnerabilities"]
        self.assertFalse(self.check())
        run.assert_not_called()
        self.assertFalse(self.target.exists())

    @patch("scripts.verify_supply_chain.subprocess.run")
    def test_download_failure_never_publishes_lock(self, run):
        run.side_effect = CalledProcessError(1, "pip")
        with self.assertRaises(CalledProcessError):
            self.check()
        self.assertFalse(self.target.exists())

    @patch("scripts.verify_supply_chain.subprocess.run")
    def test_hashed_lock_preserves_existing_file(self, run):
        self.assertTrue(self.check())
        self.assertIn("download", run.call_args.args[0])
        content = self.target.read_text()
        self.assertIn("--require-hashes", content)
        self.assertIn("sample==1.0 --hash=sha256:" + "a"*64, content)
        self.wheel["digests"]["sha256"] = "b"*64
        self.assertFalse(self.check())
        self.assertEqual(self.target.read_text(), content)

    @patch("scripts.verify_supply_chain.subprocess.run")
    def test_all_source_images_are_local_digest_references(self, run):
        refs = list(images())
        self.assertEqual([ref.split("@")[0] for ref in refs],
                         ["postgres", "quay.io/keycloak/keycloak", "eclipse-temurin", "alpine"])
        for ref in refs:
            for code in (0, 1, 2):
                run.return_value.returncode = code
                self.assertEqual(scan(ref), code == 0)
                self.assertIn("local://"+ref, run.call_args.args[0])
                self.assertIn("--exit-code", run.call_args.args[0])
                self.assertIn("--locations", run.call_args.args[0])

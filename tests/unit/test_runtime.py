import base64
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from scripts.verify_runtime import CONSTRAINTS, pins, verify_files


class RuntimeTests(TestCase):
    def test_constraints(self):
        self.assertEqual(pins(CONSTRAINTS.read_text())["starlette"], "1.11.2")
        for text in ("", "a>=1", "a==2\na==3", "a @ file:///local", "-e ."):
            with self.assertRaises(ValueError):
                pins(text)

    def test_changed_or_external_file_rejected(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        target = root / "example.py"
        target.write_bytes(b"original")
        digest = base64.urlsafe_b64encode(sha256(b"original").digest()).decode().rstrip("=")
        file = SimpleNamespace(locate=lambda: target, hash=SimpleNamespace(mode="sha256", value=digest))
        dist = SimpleNamespace(files=[file])
        self.assertEqual(verify_files(dist, root), 1)
        with self.assertRaises(ValueError):
            verify_files(dist, root / "other")
        target.write_bytes(b"modified")
        with self.assertRaises(ValueError):
            verify_files(dist, root)
        with self.assertRaises(ValueError):
            verify_files(SimpleNamespace(files=[]), root)

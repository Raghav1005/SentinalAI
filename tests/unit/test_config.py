import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from app.core.config import ConfigurationError, load_settings


ROOT = Path(__file__).resolve().parents[2]


class ConfigTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.env = dict(line.split("=", 1) for line in
                        (ROOT / ".env.example").read_text().splitlines()
                        if line.startswith("SENTINEL_"))
        self.env["SENTINEL_SECRET_DIR"] = temp.name
        self.password = secrets.token_urlsafe(32)
        self.client = secrets.token_urlsafe(32)
        self.db = self.directory / "db_password"
        self.db.write_bytes(self.password.encode() + b"\r\n")
        (self.directory / "oidc_client_secret").write_text(self.client)

    def test_valid_and_redacted(self):
        config = load_settings(self.env)
        self.assertEqual(config.db_password, self.password)
        self.assertEqual(config.oidc_client_secret, self.client)
        for value in (self.password, self.client):
            self.assertNotIn(value, repr(config))

    def test_each_setting_required(self):
        for key in self.env:
            with self.subTest(key=key), self.assertRaises(ConfigurationError):
                load_settings({k: v for k, v in self.env.items() if k != key})

    def test_reject_unapproved_values(self):
        for key, value in dict(ENV="production", ORIGIN="*", DB_HOST="external.invalid",
                               AUDIENCE="other", ISSUER=self.env["SENTINEL_ISSUER"] + "/other",
                               DEBUG="true", SECRET_DIR=".secrets").items():
            with self.subTest(key=key), self.assertRaises(ConfigurationError):
                load_settings(self.env | {"SENTINEL_" + key: value})

    def test_missing_file(self):
        self.db.unlink()
        with self.assertRaises(ConfigurationError):
            load_settings(self.env)

    def test_invalid_or_reused_credentials(self):
        for value in (b"", b"short", b"x" * 32, b"example" + self.password.encode(),
                      self.client.encode(), b"\xff" * 40, self.password.encode() + b"\nextra",
                      b"abcdef0123456789" * 17):
            self.db.write_bytes(value)
            with self.assertRaises(ConfigurationError):
                load_settings(self.env)

    def run_cli(self):
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SENTINEL_")}
        return subprocess.run([sys.executable, "-m", "app.main"], cwd=ROOT,
                              capture_output=True, text=True, env=env | self.env, timeout=10)

    def test_cli_success(self):
        run = self.run_cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn(self.password, run.stdout + run.stderr)
        self.assertNotIn(self.client, run.stdout + run.stderr)

    def test_cli_refuses_without_leaking(self):
        self.db.write_text(self.password + "!")
        run = self.run_cli()
        self.assertEqual(run.returncode, 2)
        self.assertIn("Startup refused", run.stderr)
        for value in (self.password, self.client, str(self.directory), "Traceback"):
            self.assertNotIn(value, run.stderr + run.stdout)

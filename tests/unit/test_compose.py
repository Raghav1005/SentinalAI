import os
from pathlib import Path
import json
import subprocess
from unittest import TestCase
from tempfile import TemporaryDirectory


class ComposeTests(TestCase):
    def test_private_config(self):
        with TemporaryDirectory() as folder:
            env = os.environ | dict(SENTINEL_SECRET_DIR=folder,
                POSTGRES_IMAGE="postgres@sha256:"+"a"*64,
                KEYCLOAK_IMAGE="quay.io/keycloak/keycloak@sha256:"+"b"*64)
            run = subprocess.run(["docker","compose","-f","compose.yaml","config","--format","json"],
                                 cwd=Path(__file__).resolve().parents[2], env=env,
                                 capture_output=True, text=True, timeout=30, check=True)
            config = json.loads(run.stdout)
            for service in config["services"].values():
                self.assertFalse(service.get("ports"))
                self.assertFalse(service.get("privileged"))
                self.assertNotIn("docker.sock", str(service))
                for net in service["networks"]:
                    self.assertTrue(config["networks"][net]["internal"])

import os
from pathlib import Path
import json
import subprocess
from unittest import TestCase
from unittest.mock import patch
from scripts.verify_compose import run_check
from tempfile import TemporaryDirectory


class ComposeTests(TestCase):
    def test_unique_project_cleanup(self):
        real_run = subprocess.run
        def simulate(cmd, **opts):
            if "config" in cmd:
                return real_run(cmd, **opts)
            if "exec" in cmd:
                self.assertIn("CREATE TABLE sentinel.security_events",opts["input"])
            return subprocess.CompletedProcess(cmd,0,stdout="PASS tenant isolation")

        with (TemporaryDirectory() as folder,
              patch("scripts.verify_compose.subprocess.run",side_effect=simulate) as calls,
              patch("builtins.print")):
            run_check(Path(folder))
            commands = [c.args[0] for c in calls.call_args_list]
            self.assertEqual(len(commands),5)
            self.assertEqual(len({cmd[3] for cmd in commands}),1)
            self.assertRegex(commands[0][3],r"^sentinelcheck[a-f0-9]{32}$")
            self.assertIn("down",commands[-1])
            self.assertIn("build",commands[1])
            self.assertIn("never",commands[2])
            self.assertIn("--no-build",commands[2])

    def test_failure_diagnostics_before_cleanup(self):
        real_run = subprocess.run
        def simulate(cmd, **opts):
            if "config" in cmd:
                return real_run(cmd, **opts)
            if "up" in cmd:
                raise subprocess.CalledProcessError(1,cmd)
            return subprocess.CompletedProcess(cmd,0,stdout="Read-only file system: sensitive-example")

        with (TemporaryDirectory() as folder,
              patch("scripts.verify_compose.subprocess.run",side_effect=simulate) as calls,
              patch("builtins.print") as output):
            with self.assertRaises(subprocess.CalledProcessError):
                run_check(Path(folder))
            commands = [c.args[0] for c in calls.call_args_list]
            self.assertIn("logs",commands[-3])
            self.assertIn("logs",commands[-2])
            self.assertIn("down",commands[-1])
            self.assertIn("read-only filesystem",str(output.call_args_list))
            self.assertNotIn("sensitive-example",str(output.call_args_list))

    def test_private_config(self):
        with TemporaryDirectory() as folder:
            env = os.environ | dict(SENTINEL_SECRET_DIR=folder)
            run = subprocess.run(["docker","compose","-f","compose.yaml","config","--format","json"],
                                 cwd=Path(__file__).resolve().parents[2], env=env,
                                 capture_output=True, text=True, timeout=30, check=True)
            config = json.loads(run.stdout)
            self.assertCountEqual(config["services"]["keycloak"]["tmpfs"],
                                  ["/tmp", "/opt/keycloak/data:uid=1000,gid=0"])
            kc = config["services"]["keycloak"]
            source = (Path(kc["build"]["context"])/"Dockerfile").read_text()
            self.assertRegex(source,r"^FROM quay\.io/keycloak/keycloak@sha256:[a-f0-9]{64}\n")
            self.assertIn("kc.sh build --health-enabled=true",source)
            self.assertIn("--optimized",kc["command"])
            self.assertIn("/health/ready",kc["healthcheck"]["test"][-1])
            self.assertTrue(kc["read_only"])
            self.assertRegex(config["services"]["postgres"]["image"],r"@sha256:[a-f0-9]{64}$")
            for service in config["services"].values():
                self.assertNotIn(service["user"],("root","0","0:0"))
                self.assertIn("ALL",service["cap_drop"])
                self.assertTrue(service["healthcheck"]["test"])
                self.assertFalse(service.get("ports"))
                self.assertFalse(service.get("privileged"))
                self.assertNotIn("docker.sock", str(service))
                for net in service["networks"]:
                    self.assertTrue(config["networks"][net]["internal"])

import os
from pathlib import Path
import json
import subprocess
from unittest import TestCase
from unittest.mock import patch
from scripts.verify_compose import run_check, java_candidate, patched_java, TEMURIN
from tempfile import TemporaryDirectory


class ComposeTests(TestCase):
    def test_trial_uses_only_pinned_java_and_checks_built_image(self):
        real_run = subprocess.run
        def simulate(cmd, **opts):
            if "config" in cmd:
                return real_run(cmd, **opts)
            output = "PASS tenant isolation"
            if "images" in cmd:
                output = ("a" if cmd[-1] == "postgres" else "b")*64
            return subprocess.CompletedProcess(cmd, 0, stdout=output)
        with (TemporaryDirectory() as folder,
              patch("scripts.verify_compose.subprocess.run", side_effect=simulate) as calls,
              patch("scripts.verify_supply_chain.scan", side_effect=[True, False]) as scan,
              patch("scripts.verify_identity.verify") as verify):
            with self.assertRaisesRegex(RuntimeError, "REVIEW"):
                run_check(Path(folder), trial=True)
            context = Path(folder)/"trial"
            self.assertEqual([p.name for p in context.iterdir()], ["Dockerfile"])
            source = (context/"Dockerfile").read_text()
            self.assertIn("FROM "+TEMURIN+"\n", source)
            self.assertIn("USER 1000:0", source)
            self.assertIn("COPY --from=0 --chown=1000:0 /opt/keycloak/", source)
            verify.assert_called_once_with(candidate="b"*64)
            self.assertEqual(scan.call_count, 2)
            self.assertIn("down", calls.call_args_list[-1].args[0])

    @patch("scripts.verify_compose.subprocess.run")
    def test_trial_rejects_unrelated_repository(self, run):
        with TemporaryDirectory() as folder, self.assertRaises(RuntimeError):
            java_candidate(Path(folder), "other@sha256:"+"d"*64)
        run.assert_not_called()

    @patch("scripts.verify_compose.subprocess.run")
    def test_patch_stage_isolated_and_cleanup_checks_identity(self, run):
        digest = "sha256:"+"e"*64
        def simulate(cmd, **opts):
            if "build" in cmd:
                self.assertEqual(cmd[-1], "-")
                self.assertIn("FROM "+TEMURIN, opts["input"])
                self.assertIn("dpkg --compare-versions", opts["input"])
                self.assertIn("${Version}", opts["input"])
                self.assertNotIn("COPY", opts["input"])
                Path(cmd[cmd.index("--iidfile")+1]).write_text(digest)
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([{"Id": digest}]))
        run.side_effect = simulate
        with TemporaryDirectory() as folder:
            with patched_java(Path(folder)) as tag:
                java_candidate(Path(folder), tag)
                self.assertIn("FROM "+tag, (Path(folder)/"trial/Dockerfile").read_text())
            self.assertEqual(run.call_args.args[0], ["docker","image","rm",tag])

    @patch("scripts.verify_compose.subprocess.run")
    def test_changed_trial_tag_never_removed(self, run):
        with TemporaryDirectory() as folder:
            (Path(folder)/"java.id").write_text("sha256:"+"e"*64)
            run.return_value.stdout = json.dumps([{"Id": "sha256:"+"f"*64}])
            with self.assertRaises(RuntimeError), patched_java(Path(folder)):
                self.fail("Unexpected runtime accepted")
            self.assertFalse(any("rm" in c.args[0] for c in run.call_args_list))

    def test_both_runtime_images_scanned_before_cleanup(self):
        real_run = subprocess.run
        def simulate(cmd, **opts):
            if "config" in cmd:
                return real_run(cmd, **opts)
            output = "PASS tenant isolation"
            if "images" in cmd:
                output = ("a" if cmd[-1] == "postgres" else "b") * 64
            return subprocess.CompletedProcess(cmd, 0, stdout=output)
        with (TemporaryDirectory() as folder,
              patch("scripts.verify_compose.subprocess.run", side_effect=simulate) as calls,
              patch("scripts.verify_supply_chain.scan", side_effect=[False, True]) as scan,
              self.assertRaisesRegex(RuntimeError, "REVIEW")):
            run_check(Path(folder), scan_images=True)
        self.assertEqual([call.args[0] for call in scan.call_args_list], ["a"*64, "b"*64])
        self.assertIn("down", calls.call_args_list[-1].args[0])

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
            pg = config["services"]["postgres"]
            pg_source = (Path(pg["build"]["context"])/"Dockerfile").read_text()
            self.assertRegex(pg_source, r"^FROM postgres@sha256:[a-f0-9]{64}\n")
            self.assertIn("! command -v gosu", pg_source)
            self.assertIn("FROM scratch\nCOPY --from=0 / /", pg_source)
            self.assertIn("test ! -e /usr/local/bin/gosu", pg_source)
            self.assertIn("PGDATA=/var/lib/postgresql/data", pg_source)
            self.assertEqual(pg["user"], "postgres")
            self.assertEqual(pg["build"]["network"], "none")
            for service in config["services"].values():
                self.assertNotIn(service["user"],("root","0","0:0"))
                self.assertIn("ALL",service["cap_drop"])
                self.assertTrue(service["healthcheck"]["test"])
                self.assertFalse(service.get("ports"))
                self.assertFalse(service.get("privileged"))
                self.assertNotIn("docker.sock", str(service))
                for net in service["networks"]:
                    self.assertTrue(config["networks"][net]["internal"])

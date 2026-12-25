import subprocess
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from scripts.verify_postgres import verify


class RunnerTests(TestCase):
    @patch("scripts.verify_postgres.docker")
    def test_isolated_run(self, docker):
        digest = "postgres@sha256:" + "a"*64
        cid = "b"*64
        docker.side_effect = [SimpleNamespace(stdout=digest), SimpleNamespace(stdout=cid),
                              SimpleNamespace(returncode=0),
                              SimpleNamespace(stdout="PASS tenant isolation"), None]
        with patch("builtins.print"):
            verify()
        launch = docker.call_args_list[1].args
        self.assertIn("--network=none", launch)
        self.assertIn("--pull=never", launch)
        self.assertIn(digest, launch)
        self.assertNotIn("-p", launch)
        sql = docker.call_args_list[3].kwargs["stdin"]
        self.assertLess(sql.index("CREATE TABLE sentinel.memberships"),
                        sql.index("CREATE TABLE sentinel.browser_identity"))
        self.assertIn("SET SESSION AUTHORIZATION sentinel_runtime",sql)
        docker.assert_called_with("stop",cid)

    @patch("scripts.verify_postgres.docker")
    def test_failure_cleanup(self,docker):
        cid = "a"*64
        docker.side_effect = [SimpleNamespace(stdout="postgres@sha256:"+"b"*64),
                              SimpleNamespace(stdout=cid),SimpleNamespace(returncode=0),
                              subprocess.CalledProcessError(1,"psql"),None]
        with patch("builtins.print"), self.assertRaises(subprocess.CalledProcessError):
            verify()
        docker.assert_called_with("stop",cid)

    @patch("scripts.verify_postgres.docker")
    def test_unrecognized_image(self,docker):
        docker.return_value.stdout = "unrelated:latest"
        with self.assertRaises(RuntimeError):
            verify()
        docker.assert_called_once()

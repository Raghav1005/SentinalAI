import json
import os
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.api import create_app
from app.core.config import ConfigurationError
from test_config import ConfigTests as Fixture


class ApiTests(TestCase):
    setUp = Fixture.setUp

    def make_client(self, peer="127.0.0.1", url="https://localhost:8443"):
        with patch.dict(os.environ, self.env, clear=True):
            app = create_app()
        return TestClient(app, base_url=url, client=(peer, 1234))

    def test_missing_config(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ConfigurationError):
            create_app()

    def test_probes(self):
        with self.make_client() as c:
            self.assertTrue(c.app.state.started)
            self.assertEqual(c.get("/live").json(), {"status":"live"})
            self.assertEqual(c.get("/ready").status_code, 503)
            for path in ("/docs", "/openapi.json", "/redoc"):
                self.assertEqual(c.get(path).status_code, 404)
        self.assertFalse(c.app.state.started)

    def test_private(self):
        with self.make_client("192.0.2.2") as c:
            self.assertEqual(c.get("/live", headers={"X-Forwarded-For":"127.0.0.1"}).status_code, 404)
        with self.make_client(url="http://localhost:8443") as c:
            self.assertEqual(c.get("/live").status_code, 400)

    def test_policy(self):
        with self.make_client() as c:
            for headers, status in [({"Origin":"https://other.invalid"},403),
                                    ({"Host":"other.invalid"},400),
                                    ({"Content-Length":"650000"},413)]:
                r = c.get("/live", headers=headers)
                self.assertEqual(r.status_code, status)
                self.assertEqual(r.headers["x-frame-options"], "DENY")
                self.assertNotIn("access-control-allow-origin", r.headers)

    def test_validation_does_not_echo_input(self):
        with self.make_client() as c:
            @c.app.get("/validate")
            async def validate(number: int):
                return number

            result = c.get("/validate", params={"number":self.password})
            self.assertEqual(result.status_code, 422)
            self.assertNotIn(self.password, result.text)

    def test_chunked(self):
        with self.make_client() as c:
            r = c.post("/live", content=iter([b"a"*40000,b"b"*40000]))
            self.assertEqual(r.status_code, 413)
            self.assertEqual(c.post("/live", content=b"x").status_code, 415)

    def test_errors_and_logs(self):
        with self.make_client() as c:
            @c.app.get("/error")
            async def error():
                raise ValueError(self.password)

            with self.assertLogs("sentinel.http", "INFO") as logs:
                r = c.get("/error?secret="+self.password, headers={"X-Request-ID":self.password})
            self.assertEqual(r.status_code, 500)
            self.assertNotIn(self.password, r.text + str(logs.output))
            record = json.loads(logs.records[0].msg)
            self.assertEqual(record["request_id"], r.headers["x-request-id"])
            self.assertGreaterEqual(record["duration_ms"], 0)
            self.assertNotEqual(c.get("/live").headers["x-request-id"], record["request_id"])


del Fixture

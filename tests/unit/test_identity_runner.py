import json
import os
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
import httpx
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import AsyncMock, Mock, patch

from cryptography import x509
from app.policy import Grant
from app import server
from scripts import verify_identity as runner


class IdentityRunnerTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.users, self.grants = runner.provision(self.root)

    def test_realm(self):
        realm = json.loads((self.root/"idp"/"sentinelai-realm.json").read_text())
        client, = realm["clients"]
        self.assertEqual(client["redirectUris"],[runner.ORIGIN+"/v1/auth/callback"])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"],"S256")
        for field in ("implicitFlowEnabled","directAccessGrantsEnabled","publicClient",
                      "fullScopeAllowed","serviceAccountsEnabled"):
            self.assertFalse(client[field])
        self.assertEqual([u["id"] for u in self.users],[g[0] for g in self.grants])
        self.assertEqual(len({g[1] for g in self.grants}),2)
        self.assertNotEqual(client["secret"],(self.root/"db_password").read_text())

    @patch("scripts.verify_identity.docker")
    def test_incomplete_runtime_library_check_denies_login(self, docker):
        docker.return_value.stdout = ""
        with self.assertRaisesRegex(RuntimeError, "library mismatch"):
            runner.verify_libraries("fixture")
        self.assertIn("/opt/keycloak/lib/lib/main/io.opentelemetry.opentelemetry-api-1.62.0.jar",
                      docker.call_args.args)

    def test_unpatched_development_server_refused(self):
        with patch("app.server.version", return_value="1.0.0"), patch("app.server.server") as start:
            self.assertEqual(server.main(), 1)
            start.assert_not_called()

    def test_missing_key_refuses_https(self):
        with self.assertRaises(ValueError):
            server.server(Mock(), self.root/"missing")

    def test_tls(self):
        keys = []
        for folder in ("db","idp","api"):
            cert = self.root/folder/"tls.crt"
            ctx = ssl.create_default_context(cafile=cert)
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED)
            ctx.load_cert_chain(cert,self.root/folder/"tls.key")
            parsed = x509.load_pem_x509_certificate(cert.read_bytes())
            self.assertFalse(parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
            keys.append(parsed.public_key().public_numbers())
        self.assertEqual(len({key.n for key in keys}), 3)

    def test_live_https_session_and_boundary(self):
        identity = AsyncMock()
        identity.exchange.return_value = (runner.ISSUER, "fixture")
        identity.resolve.return_value = Grant(uuid4(), uuid4(), "S", 1, True)
        env = dict(SENTINEL_ENV="development", SENTINEL_ORIGIN=runner.ORIGIN,
                   SENTINEL_ISSUER=runner.ISSUER, SENTINEL_AUDIENCE=runner.CLIENT,
                   SENTINEL_DB_HOST="127.0.0.1", SENTINEL_SECRET_DIR=str(self.root))
        with patch.dict(os.environ, env, clear=True):
            app = runner.create_app(identity=identity)
        with runner.live_api(app, self.root) as api:
            self.assertTrue(app.state.started)
            self.assertEqual(api.get("/ready").status_code, 503)
            self.assertEqual(api.get("/live", headers={"host": "localhost:8443"}).status_code, 400)
            self.assertEqual(api.get("/live", headers={"origin": runner.IDP_ORIGIN}).status_code, 403)
            self.assertEqual(api.get("/live", headers={"x-forwarded-for": "192.0.2.1"}).status_code, 200)
            self.assertEqual(api.post("/live", content=b"x"*65537).status_code, 413)
            wrong_ca = ssl.create_default_context(cafile=self.root/"idp"/"tls.crt")
            with self.assertRaises(httpx.ConnectError):
                httpx.get(runner.ORIGIN+"/live", verify=wrong_ca, trust_env=False, timeout=3)
            login = api.get("/v1/auth/login")
            query = parse_qs(urlsplit(login.headers["location"]).query)
            self.assertEqual(query["redirect_uri"], [runner.ORIGIN+"/v1/auth/callback"])
            path = "/v1/auth/callback?code=fixture&state="+query["state"][0]
            self.assertEqual(api.get(path).status_code, 302)
            self.assertEqual(api.get(path).status_code, 401)
            self.assertEqual(api.get("/v1/me").status_code, 200)
            self.assertNotIn("cookie", api.build_request("GET", runner.ISSUER).headers)
        self.assertFalse(app.state.started)

    @patch("scripts.verify_identity.docker")
    def test_scoped_cleanup_and_bindings(self,docker):
        cid = "a"*64
        docker.return_value = SimpleNamespace(stdout=cid,returncode=0)
        for service,port in ((runner.database,"127.0.0.1::5432"),(runner.keycloak,"127.0.0.1:8443:8443")):
            docker.reset_mock()
            with self.assertRaisesRegex(RuntimeError,"test failure"):
                with service(self.root,"test-image"):
                    raise RuntimeError("test failure")
            args = docker.call_args_list[0].args
            self.assertIn(port,args)
            self.assertIn("--cap-drop=ALL",args)
            self.assertNotIn(self.users[0]["credentials"][0]["value"],str(args))
            docker.assert_called_with("stop",cid)

    @patch("scripts.verify_identity.httpx.Client")
    def test_untrusted_form(self,client):
        api = Mock()
        api.get.return_value = SimpleNamespace(status_code=302,headers={
            "location":runner.ISSUER+"/protocol/openid-connect/auth?state=example"})
        browser = client.return_value.__enter__.return_value
        browser.get.return_value.text = '<form id="kc-form-login" action="https://other.invalid/">'
        with self.assertRaisesRegex(RuntimeError,"trusted login form"):
            runner.sign_in(api,None,self.users[0])
        browser.post.assert_not_called()

    @patch("scripts.verify_identity.execute")
    @patch("scripts.verify_identity.docker")
    def test_provisioning(self,docker,execute):
        docker.return_value = SimpleNamespace(returncode=0,stdout="127.0.0.1:55111")
        self.assertEqual(runner.seed("test",self.root,self.grants),55111)
        first,second,events,seed = execute.call_args_list
        self.assertIn("CREATE TABLE sentinel.security_events",events.args[1])
        self.assertIn("sentinel_event_writer TO sentinel_runtime",seed.args[1])
        self.assertIn("CREATE TABLE sentinel.memberships",first.args[1])
        self.assertIn("CREATE TABLE sentinel.browser_identity",second.args[1])
        self.assertIn("NOBYPASSRLS",seed.args[1])
        for sub,tenant,actor,_ in self.grants:
            for value in (sub,tenant,actor):
                self.assertIn(value,seed.args[1])
        docker.return_value.stdout = "0.0.0.0:55111"
        with self.assertRaises(RuntimeError):
            runner.seed("test",self.root,self.grants)

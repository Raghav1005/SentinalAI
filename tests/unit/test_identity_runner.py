import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from cryptography import x509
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
        for field in ("implicitFlowEnabled","directAccessGrantsEnabled","publicClient"):
            self.assertFalse(client[field])
        self.assertEqual([u["id"] for u in self.users],[g[0] for g in self.grants])
        self.assertEqual(len({g[1] for g in self.grants}),2)
        self.assertNotEqual(client["secret"],(self.root/"db_password").read_text())

    def test_tls(self):
        keys = []
        for folder in ("db","idp"):
            cert = self.root/folder/"tls.crt"
            ctx = ssl.create_default_context(cafile=cert)
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode,ssl.CERT_REQUIRED)
            ctx.load_cert_chain(cert,self.root/folder/"tls.key")
            parsed = x509.load_pem_x509_certificate(cert.read_bytes())
            self.assertFalse(parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
            keys.append(parsed.public_key().public_numbers())
        self.assertNotEqual(*keys)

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

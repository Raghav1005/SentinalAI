from dataclasses import replace
import os
from unittest import TestCase, mock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from fastapi.testclient import TestClient
from app.api import create_app
from app.browser import SESSION, Session
from app.policy import Grant
from test_config import ConfigTests as Fixture


class BrowserTests(TestCase):
    prepare = Fixture.setUp

    def setUp(self):
        self.prepare()
        self.idp = mock.AsyncMock()
        self.grant = Grant(uuid4(), uuid4(), "S", 1, True)
        self.idp.resolve.return_value = self.grant
        self.idp.exchange.return_value = (self.env["SENTINEL_ISSUER"], "synthetic")
        self.origin = self.env["SENTINEL_ORIGIN"]
        with mock.patch.dict(os.environ, self.env, clear=True):
            api = create_app(identity=self.idp)
        self.http = self.enterContext(TestClient(api, base_url=self.origin,
                    client=("127.0.0.1", 1234), follow_redirects=False))

    def start(self):
        reply = self.http.get("/v1/auth/login")
        self.assertEqual(reply.status_code, 302)
        query = parse_qs(urlsplit(reply.headers["location"]).query)
        return "/v1/auth/callback?code=synthetic&state=" + query["state"][0]

    def test_login_logout(self):
        path = self.start()
        reply = self.http.get(path)
        self.assertEqual(reply.status_code, 302)
        cookie = next(h for h in reply.headers.get_list("set-cookie") if h.startswith(SESSION))
        for attr in ("HttpOnly","Secure","SameSite=lax","Path=/"):
            self.assertIn(attr,cookie)
        self.assertEqual(self.http.get(path).status_code,401)
        self.idp.exchange.assert_awaited_once()
        me = self.http.get("/v1/me").json()
        self.assertEqual(me["tenant"],str(self.grant.tenant))
        url = "/v1/auth/logout"
        for headers in ({},{"origin":self.origin},{"x-csrf-token":me["csrf"]}):
            self.assertEqual(self.http.post(url,headers=headers).status_code,403)
        headers = {"origin":self.origin,"x-csrf-token":me["csrf"]}
        self.assertEqual(self.http.post(url,headers=headers).status_code,204)
        self.assertEqual(self.http.get("/v1/me").status_code,401)
        self.idp.revoke.assert_awaited_once()

    def test_wrong_state(self):
        path = self.start()
        self.assertEqual(self.http.get(path+"x").status_code,401)
        self.assertEqual(self.http.get(path).status_code,401)
        self.idp.exchange.assert_not_called()

    def test_changed_tenant(self):
        self.http.get(self.start())
        self.idp.resolve.return_value = replace(self.grant,tenant=uuid4())
        self.assertEqual(self.http.get("/v1/me").status_code,403)
        self.assertEqual(self.http.get("/v1/me").status_code,401)

    def test_service_account(self):
        self.idp.resolve.return_value = replace(self.grant,role="W")
        self.assertEqual(self.http.get(self.start()).status_code,403)

    def test_expiry(self):
        s = Session(("issuer","subject"),self.grant,"synthetic",0,0)
        self.assertFalse(s.expired(899))
        self.assertTrue(s.expired(900))
        s.seen = 28799
        self.assertTrue(s.expired(28800))


del Fixture

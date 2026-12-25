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

    def test_assigned_knowledge_search(self):
        from app.rag.api import SearchService
        from app.rag.search import Answer

        path = "/v1/knowledge/search"
        item = dict(incident_id=str(uuid4()), query="login")
        self.assertEqual(self.http.post(path, json=item).status_code, 404)
        engine = mock.Mock()
        engine.search.return_value = Answer(evidence=(), query_kind="general",
                                             context_tokens=0, timings_ms={})
        assignment = mock.Mock(return_value=True)
        with mock.patch.dict(os.environ, self.env, clear=True):
            api = create_app(identity=self.idp, knowledge=SearchService(engine, assignment))
        self.http = self.enterContext(TestClient(api, base_url=self.origin,
                                      client=("127.0.0.1", 1234), follow_redirects=False))
        self.assertEqual(self.http.post(path, json=item).status_code, 401)
        self.http.get(self.start())
        csrf = self.http.get("/v1/me").json()["csrf"]
        headers = {"origin": self.origin, "x-csrf-token": csrf}
        self.assertEqual(self.http.post(path, json=item).status_code, 403)
        self.assertEqual(self.http.post(path, headers=headers,
                         json=item | {"tenant_id": str(uuid4())}).status_code, 422)
        engine.search.assert_not_called()
        self.assertEqual(self.http.post(path, json=item, headers=headers).status_code, 200)
        self.assertEqual(engine.search.call_args.args, (self.grant, "login"))
        assignment.side_effect = [True, False]
        self.assertEqual(self.http.post(path, json=item, headers=headers).status_code, 403)
        self.idp.resolve.return_value = replace(self.grant, version=2)
        self.assertEqual(self.http.post(path, json=item, headers=headers).status_code, 403)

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

    def test_login_limit_does_not_trust_forwarded_ips(self):
        for _ in range(10):
            self.start()
        reply = self.http.get("/v1/auth/login", headers={"X-Forwarded-For": "192.0.2.22"})
        self.assertEqual(reply.status_code, 429)
        self.assertTrue(1 <= int(reply.headers["retry-after"]) <= 60)

    def test_membership_store_unavailable(self):
        self.http.get(self.start())
        self.idp.resolve.side_effect = ConnectionError("sensitive detail")
        reply = self.http.get("/v1/me")
        self.assertEqual(reply.status_code, 503)
        self.assertNotIn("sensitive", reply.text)
        self.idp.resolve.side_effect = None
        self.assertEqual(self.http.get("/v1/me").status_code, 200)

    def test_postgres_identity_binding(self):
        ca = self.directory / "test.crt"
        ca.write_text("synthetic")
        with mock.patch.dict(os.environ, self.env, clear=True):
            api = create_app(database_ca=ca)
        conn = mock.MagicMock()
        conn.info.transaction_status = 0
        with (mock.patch("app.database.connect") as connect,
              mock.patch("app.keycloak.Keycloak.exchange",return_value=self.idp.exchange.return_value),
              TestClient(api,base_url=self.origin,client=("127.0.0.1",443),
                         follow_redirects=False) as client):
            self.http = client
            connect.return_value.__enter__.return_value = conn
            mapping = (self.grant.tenant, self.grant.actor)
            conn.execute.return_value.fetchone.side_effect = [
                mapping, ("S",1), mapping, ("S",2)]
            login = client.get(self.start())
            self.assertEqual(login.status_code,302)
            self.assertEqual(client.get("/v1/me").status_code,403)
            self.assertEqual(client.get("/v1/me").status_code,401)
            audits = [c.args[1] for c in conn.execute.call_args_list
                      if "INSERT INTO sentinel.audit" in c.args[0]]
            self.assertEqual([a[-2:] for a in audits],[("login",True),("authorize",False)])
            self.assertEqual(audits[0][2].hex,login.headers["x-request-id"])
            events = [c.args[1] for c in conn.execute.call_args_list
                      if "INSERT INTO sentinel.security_events" in c.args[0]]
            self.assertEqual([a[1:] for a in events], [
                ("challenge",302),("callback",302),("session",403),("session",401)])
            self.assertEqual(events[1][0].hex,login.headers["x-request-id"])

    def test_audit_outage_does_not_release_login_redirect(self):
        ca = self.directory / "fixture.crt"
        ca.write_text("synthetic")
        with mock.patch.dict(os.environ, self.env, clear=True):
            api = create_app(database_ca=ca)
        with (mock.patch("app.database.connect",side_effect=RuntimeError(self.password)) as connect,
              TestClient(api,base_url=self.origin,client=("127.0.0.1",443),
                         follow_redirects=False) as client,
              self.assertLogs("sentinel.http", "ERROR") as log):
            response = client.get("/v1/auth/login")
        self.assertEqual(response.status_code,503)
        self.assertNotIn("location",response.headers)
        self.assertNotIn("set-cookie",response.headers)
        self.assertNotIn(self.password,response.text+str(log.output))
        connect.assert_called_once()

    def test_readiness_recovery(self):
        ca = self.directory / "fixture.crt"
        ca.write_text("fixture")
        with mock.patch.dict(os.environ,self.env,clear=True):
            api = create_app(database_ca=ca)
        with (mock.patch("app.keycloak.Keycloak.ready",return_value=True),
              mock.patch("app.database.MembershipResolver.ready",
                         side_effect=[True,False,ConnectionError(self.password),True]),
              TestClient(api,base_url=self.origin,client=("127.0.0.1",443)) as client,
              self.assertLogs("sentinel.http","WARNING") as logs):
            for status in (200,503,503,200):
                reply = client.get("/ready")
                self.assertEqual(reply.status_code,status)
                self.assertNotIn(self.password,reply.text)
        self.assertNotIn(self.password,str(logs.output))


del Fixture

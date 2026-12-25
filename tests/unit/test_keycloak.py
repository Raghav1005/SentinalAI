from time import time
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from urllib.parse import parse_qs
import secrets

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from app.auth import Login
from app.keycloak import Keycloak


class KeycloakTests(IsolatedAsyncioTestCase):
    def setUp(self):
        self.settings = SimpleNamespace(issuer="https://issuer.invalid/realms/test",
            audience="sentinelai-api", origin="https://localhost:8443",
            oidc_client_secret=secrets.token_urlsafe(32))
        self.login = Login()
        self.routes = []
        self.revoke_status = 200
        self.key = generate_private_key(public_exponent=65537,key_size=2048)
        self.adapter = Keycloak(self.settings,None,transport=httpx.MockTransport(self.respond))

    def respond(self, request):
        self.assertEqual(request.url.host,"issuer.invalid")
        route = request.url.path.rsplit("/",1)[-1]
        self.routes.append(route)
        if route == "certs":
            self.assertNotIn("authorization",request.headers)
            key = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(),as_dict=True)
            return httpx.Response(200,json={"keys":[dict(key,kid="one",alg="RS256",use="sig")]})
        self.assertIn("authorization",request.headers)
        if route == "revoke":
            return httpx.Response(self.revoke_status)
        self.assertEqual(parse_qs(request.content.decode())["code_verifier"],[self.login.verifier])
        now = int(time())
        payload = dict(iss=self.settings.issuer,sub="test",aud=self.settings.audience,
                       nonce=self.login.nonce,azp=self.settings.audience,iat=now,exp=now+60,typ="ID")
        signed = jwt.encode(payload,self.key,algorithm="RS256",headers={"kid":"one"})
        return httpx.Response(200,json=dict(id_token=signed,refresh_token=secrets.token_urlsafe()))

    async def test_exchange(self):
        identity = await self.adapter.exchange("synthetic",self.login)
        self.assertEqual(identity,(self.settings.issuer,"test"))
        self.assertEqual(self.routes,["token","revoke","certs"])

    async def test_revoke_required(self):
        self.revoke_status = 503
        with self.assertRaises(PermissionError):
            await self.adapter.exchange("synthetic",self.login)
        self.assertEqual(self.routes,["token","revoke"])

    async def test_readiness_rejects_unexpected_endpoint(self):
        base = self.settings.issuer+"/protocol/openid-connect/"
        metadata = dict(issuer=self.settings.issuer, token_endpoint=base+"token",
                        jwks_uri=base+"certs",revocation_endpoint=base+"revoke")
        self.adapter.transport = httpx.MockTransport(lambda request:httpx.Response(200,json=metadata))
        self.assertTrue(await self.adapter.ready())
        metadata["jwks_uri"] = "https://other.invalid/certs"
        self.assertFalse(await self.adapter.ready())

from unittest import TestCase
from types import SimpleNamespace
from time import time
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from app.auth import Login, consume, verify_identity


class AuthTests(TestCase):
    def setUp(self):
        self.login = Login()
        self.settings = SimpleNamespace(origin="https://localhost:8443",
                                        audience="sentinelai-api", issuer="https://issuer.invalid")

    def test_pkce(self):
        url = self.login.redirect(self.settings)
        self.assertIn("code_challenge_method=S256", url)
        self.assertNotIn(self.login.verifier, url)

    def test_callback(self):
        store = {"browser":self.login}
        self.assertIs(consume(store, "browser", self.login.state), self.login)
        with self.assertRaises(PermissionError):
            consume(store, "browser", self.login.state)
        with self.assertRaises(PermissionError):
            consume({"browser":self.login}, "browser", "wrong")

    def test_signed_claims(self):
        key = generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time())
        claims = dict(iss=self.settings.issuer, sub="synthetic", aud=self.settings.audience,
                      nonce=self.login.nonce, azp=self.settings.audience, iat=now, exp=now+60, typ="ID")

        def verify(changes):
            token = jwt.encode(claims | changes, key, algorithm="RS256", headers={"kid":"test"})
            return verify_identity(token, self.settings, self.login, {"test":key.public_key()})

        self.assertEqual(verify({}), (self.settings.issuer, "synthetic"))
        for item in (dict(nonce="bad"),dict(exp=now-1),dict(aud="bad"),dict(typ="Bearer"),
                     dict(iss="bad"),dict(azp="bad")):
            with self.assertRaises(PermissionError):
                verify(item)

"""Keycloak authorization code initiation and ID token verification primitives."""
import base64
from dataclasses import dataclass, field
from hashlib import sha256
import secrets
from time import monotonic
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey


@dataclass(frozen=True, repr=False)
class Login:
    state: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    verifier: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    expires: float = field(default_factory=lambda: monotonic() + 180)

    def redirect(self, settings):
        digest = sha256(self.verifier.encode()).digest()
        params = dict(response_type="code", client_id=settings.audience, scope="openid",
                      redirect_uri=settings.origin + "/v1/auth/callback", state=self.state,
                      nonce=self.nonce, code_challenge_method="S256",
                      code_challenge=base64.urlsafe_b64encode(digest).decode().rstrip("="))
        return settings.issuer + "/protocol/openid-connect/auth?" + urlencode(params)


def consume(pending, browser_session, state):
    """Caller provides a server-owned, atomic pop store keyed by browser session."""
    login = pending.pop(browser_session, None)
    if not login or monotonic() >= login.expires or not secrets.compare_digest(login.state, state):
        raise PermissionError("Rejected callback")
    return login


def verify_identity(token, settings, login, trusted_keys):
    """Only accept keys from the configured realm. Never resolve token-supplied URLs."""
    try:
        kid = jwt.get_unverified_header(token)["kid"]
        key = trusted_keys[kid]
        if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
            raise ValueError()
        data = jwt.decode(token, key, algorithms=["RS256"], audience=settings.audience,
                          issuer=settings.issuer, options={"strict_aud": True, "require":
                          ["exp","iat","sub","iss","aud","nonce","typ","azp"]})
        if (data["typ"] != "ID" or data["azp"] != settings.audience or not data["sub"]
                or not secrets.compare_digest(data["nonce"], login.nonce)):
            raise ValueError()
        return data["iss"], data["sub"]
    except (jwt.PyJWTError, ValueError, TypeError, KeyError, OverflowError):
        raise PermissionError("Invalid identity") from None

"""Short-lived code exchange. Do not retain provider tokens in local sessions."""
import httpx
import jwt

from app.auth import verify_identity


class Keycloak:
    def __init__(self, settings, resolve, *, transport=None, issuer_ca=None):
        import ssl
        self.tls = ssl.create_default_context(cafile=issuer_ca) if issuer_ca else True
        self.settings = settings
        self.resolve = resolve
        self.transport = transport

    async def ready(self) -> bool:
        issuer = self.settings.issuer
        async with httpx.AsyncClient(transport=self.transport, verify=self.tls, timeout=2,
                                     trust_env=False, follow_redirects=False) as client:
            response = await client.get(issuer+"/.well-known/openid-configuration")
            metadata = response.raise_for_status().json()
            base = issuer+"/protocol/openid-connect/"
            return (metadata.get("issuer") == issuer
                    and metadata.get("token_endpoint") == base+"token"
                    and metadata.get("jwks_uri") == base+"certs"
                    and metadata.get("revocation_endpoint") == base+"revoke")

    async def exchange(self, code, login):
        config = self.settings
        endpoint = config.issuer + "/protocol/openid-connect/"
        auth = (config.audience, config.oidc_client_secret)
        try:
            async with httpx.AsyncClient(transport=self.transport, verify=self.tls, timeout=5, trust_env=False,
                                         follow_redirects=False) as client:
                response = await client.post(endpoint+"token", auth=auth, data={
                    "grant_type":"authorization_code", "code":code,
                    "redirect_uri":config.origin+"/v1/auth/callback",
                    "code_verifier":login.verifier})
                tokens = response.raise_for_status().json()
                # No refresh support. Retire the grant before creating any browser session.
                refresh = tokens["refresh_token"]
                if not isinstance(refresh, str) or not refresh:
                    raise ValueError()
                revoked = await client.post(endpoint+"revoke", auth=auth, data={
                    "token":refresh, "token_type_hint":"refresh_token"})
                revoked.raise_for_status()
                keys = (await client.get(endpoint+"certs")).raise_for_status().json()["keys"]
                trusted = {}
                for key in keys:
                    if (key.get("use") == "sig" and key.get("alg") == "RS256"
                            and key.get("kty") == "RSA"):
                        if key["kid"] in trusted:
                            raise ValueError()
                        trusted[key["kid"]] = jwt.PyJWK.from_dict(key).key
                return verify_identity(tokens["id_token"], config, login, trusted)
        except (ValueError, TypeError, KeyError, AttributeError, httpx.HTTPError, jwt.PyJWTError):
            raise PermissionError("Identity verification unavailable") from None

    async def revoke(self, subject):
        """No retained grant. Keycloak SSO logout is separate from local logout."""
        if subject[0] != self.settings.issuer:
            raise PermissionError("Unknown issuer")

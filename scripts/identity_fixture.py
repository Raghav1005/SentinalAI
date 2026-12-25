"""Generate short-lived development credentials for one isolated acceptance run."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
from pathlib import Path
from secrets import token_urlsafe
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORIGIN = "https://127.0.0.1:9443"
IDP_ORIGIN = "https://localhost:8443"
ISSUER = IDP_ORIGIN + "/realms/sentinelai"
CLIENT = "sentinelai-api"


def certificate(folder: Path):
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key,hashes.SHA256()))
    (folder/"tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder/"tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))


def provision(root: Path):
    for subdir in ("idp","db","api"):
        folder = root/subdir
        folder.mkdir(mode=0o700)
        certificate(folder)
    for name in ("db_password", "oidc_client_secret"):
        (root/name).write_text(token_urlsafe(36), encoding="ascii")
    users = []
    grants = []
    for role, username in (("S","synthetic-analyst"),("V","synthetic-viewer")):
        subject = str(uuid4())
        users.append(dict(id=subject, username=username, enabled=True, emailVerified=True,
                          email=username+"@example.invalid", firstName="Synthetic", lastName=role,
                          credentials=[dict(type="password", value=token_urlsafe(36), temporary=False)]))
        grants.append((subject,str(uuid4()),str(uuid4()),role))
    client = dict(clientId=CLIENT, protocol="openid-connect", publicClient=False,
                  secret=(root/"oidc_client_secret").read_text(encoding="ascii"),
                  clientAuthenticatorType="client-secret", standardFlowEnabled=True,
                  implicitFlowEnabled=False, directAccessGrantsEnabled=False, fullScopeAllowed=False,
                  serviceAccountsEnabled=False, redirectUris=[ORIGIN+"/v1/auth/callback"],
                  webOrigins=[ORIGIN], attributes={"pkce.code.challenge.method":"S256"})
    realm = dict(realm="sentinelai",enabled=True,sslRequired="all",registrationAllowed=False,
                 bruteForceProtected=True,clients=[client],users=users)
    (root/"idp"/"sentinelai-realm.json").write_text(json.dumps(realm),encoding="utf-8")
    return users, grants

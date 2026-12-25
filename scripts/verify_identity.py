"""Owner-run integration check. Uses local Docker images, no external IdP."""
from contextlib import contextmanager
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import urlsplit

from threading import Thread
import httpx
from psycopg import sql

from app.api import create_app
from app.server import server
from scripts.identity_fixture import ORIGIN, IDP_ORIGIN, ISSUER, CLIENT, provision
from scripts.verify_postgres import ROOT, docker
from scripts.prepare_keycloak import artifacts


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def image(repository, tag):
    result = docker("image","inspect",repository+":"+tag,
                    "--format","{{range .RepoDigests}}{{println .}}{{end}}")
    for ref in result.stdout.splitlines():
        if re.fullmatch(re.escape(repository)+r"@sha256:[0-9a-f]{64}",ref):
            print("Using",ref,flush=True)
            return ref
    raise RuntimeError("Missing repository digest for "+repository)


@contextmanager
def service(*args):
    cid = docker("run","--rm","--detach","--pull=never","--cap-drop=ALL",
                 "--security-opt=no-new-privileges","--cpus=2",*args).stdout.strip()
    require(re.fullmatch("[a-f0-9]{64}",cid),"Missing container ID")
    try:
        yield cid
    finally:
        if docker("inspect",cid,check=False).returncode == 0:
            docker("stop",cid)


def database(root, ref):
    return service("--memory=512m","--user","postgres","-p","127.0.0.1::5432",
        "--tmpfs","/var/lib/postgresql/data:rw,size=256m",
        "--env","PGDATA=/var/lib/postgresql/data/check","--env","POSTGRES_DB=sentinelai",
        "--mount",f"type=bind,src={root/'db'},dst=/fixture,readonly",
        "--entrypoint","sh",ref,"-ec",
        'umask 077; cat /fixture/tls.key > /tmp/db.key; '
        'export POSTGRES_PASSWORD="$(head -c 48 /dev/urandom | base64)"; '
        'exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/fixture/tls.crt '
        '-c ssl_key_file=/tmp/db.key -c log_statement=none')


def keycloak(root, ref):
    return service("--memory=1536m","--user","1000:0","-p","127.0.0.1:8443:8443",
        "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/opt/keycloak/data:uid=1000,gid=0",
        "--mount",f"type=bind,src={root/'idp'},dst=/opt/keycloak/data/import,readonly",
        ref,"start","--optimized","--import-realm","--hostname="+IDP_ORIGIN,"--http-enabled=false",
        "--https-certificate-file=/opt/keycloak/data/import/tls.crt",
        "--https-certificate-key-file=/opt/keycloak/data/import/tls.key")


def execute(cid, statement):
    return docker("exec","-i",cid,"psql","-X","-qAt","-v","ON_ERROR_STOP=1",
                  "-U","postgres","-d","sentinelai",stdin=statement).stdout.strip()


def seed(cid, root, grants):
    deadline = monotonic()+60
    while docker("exec",cid,"pg_isready","-h","127.0.0.1","-U","postgres",
                 check=False).returncode:
        require(monotonic()<deadline,"PostgreSQL startup timed out")
        sleep(1)
    for name in ("001_foundation.sql","002_browser_identity.sql","003_security_events.sql"):
        execute(cid,(ROOT/"migrations"/name).read_text(encoding="utf-8"))
    password = (root/"db_password").read_text(encoding="ascii")
    statements = [sql.SQL("CREATE ROLE sentinel_runtime LOGIN NOINHERIT NOSUPERUSER "
                          "NOBYPASSRLS PASSWORD {};").format(password).as_string(),
                  "GRANT sentinel_api, sentinel_event_writer TO sentinel_runtime;"]
    for sub,tenant,actor,role in grants:
        statements.append(sql.SQL("INSERT INTO sentinel.memberships (tenant_id, actor_id, role) "
                                  "VALUES ({},{},{});").format(tenant,actor,role).as_string())
        statements.append(sql.SQL("INSERT INTO sentinel.browser_identity VALUES ({},{},{},{});")
                          .format(ISSUER,sub,tenant,actor).as_string())
    execute(cid,"\n".join(statements))
    address = docker("port",cid,"5432/tcp").stdout.strip()
    require(re.fullmatch(r"127\.0\.0\.1:[0-9]+",address),"Unexpected database binding")
    return int(address.split(":")[1])


class Form(HTMLParser):
    action = None

    def handle_starttag(self,tag,attrs):
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login":
            self.action = fields.get("action")


def wait_for_realm(ctx):
    deadline = monotonic()+180
    with httpx.Client(verify=ctx,trust_env=False,timeout=4) as client:
        while monotonic()<deadline:
            try:
                r = client.get(ISSUER+"/.well-known/openid-configuration")
                if r.status_code == 200:
                    require(r.json().get("issuer")==ISSUER,"Unexpected issuer")
                    return
            except httpx.TransportError:
                pass
            sleep(2)
    raise RuntimeError("Keycloak HTTPS discovery timed out")


def sign_in(api, ctx, user):
    start = api.get("/v1/auth/login")
    require(start.status_code==302,"Login initiation failed")
    url = start.headers["location"]
    require(url.startswith(ISSUER+"/protocol/openid-connect/auth?"),"Unexpected login endpoint")
    with httpx.Client(verify=ctx,trust_env=False,follow_redirects=False,timeout=15) as client:
        page = client.get(url)
        parser = Form()
        parser.feed(page.text)
        require(parser.action and parser.action.startswith(ISSUER+"/login-actions/authenticate?"),
                "Missing trusted login form")
        reply = client.post(parser.action,data={"username":user["username"],
                                                "password":user["credentials"][0]["value"]})
        target = reply.headers.get("location","")
        require(reply.status_code in (302,303) and target.startswith(ORIGIN+"/v1/auth/callback?"),
                "Synthetic user sign-in failed")
    path = "/v1/auth/callback?"+urlsplit(target).query
    callback = api.get(path)
    require(callback.status_code==302,f"Callback rejected with HTTP {callback.status_code}")
    require(api.get(path).status_code==401,"Callback replay accepted")


@contextmanager
def live_api(app, root):
    listener = server(app, root/"api")
    thread = Thread(target=listener.run, daemon=True)
    thread.start()
    try:
        deadline = monotonic() + 15
        while not listener.started:
            require(thread.is_alive() and monotonic() < deadline,
                    "API startup failed. Check loopback port 9443")
            sleep(0.05)
        tls = ssl.create_default_context(cafile=root/"api"/"tls.crt")
        with httpx.Client(base_url=ORIGIN, verify=tls, trust_env=False,
                          timeout=15, follow_redirects=False) as api:
            probe = api.get("/live")
            require(probe.status_code == 200 and "server" not in probe.headers,
                    "HTTPS liveness check failed")
            yield api
    finally:
        listener.should_exit = True
        thread.join(20)
        require(not thread.is_alive(), "API shutdown timed out")


def exercise(root, cid, port, users, grants, ctx):
    env = dict(SENTINEL_ENV="development",SENTINEL_ORIGIN=ORIGIN,SENTINEL_ISSUER=ISSUER,
               SENTINEL_AUDIENCE=CLIENT,SENTINEL_DB_HOST="127.0.0.1",SENTINEL_SECRET_DIR=str(root))
    os.environ.update(env)
    app = create_app(database_ca=root/"db"/"tls.crt", issuer_ca=root/"idp"/"tls.crt",
                     database_port=port)
    with live_api(app, root) as api:
        require(api.get("/ready").status_code==200,"Identity dependencies not ready")
        for user, (_,tenant,actor,role) in zip(users,grants,strict=True):
            sign_in(api,ctx,user)
            result = api.get("/v1/me")
            require(result.status_code==200,"Session unavailable")
            data = result.json()
            require((data["tenant"],data["actor"],data["role"])==(tenant,actor,role),
                    "Incorrect tenant or grant")
            require(api.post("/v1/auth/logout").status_code==403,"Missing CSRF accepted")
            if role == "S":
                execute(cid,"UPDATE sentinel.memberships SET active=false WHERE role='S';")
                require(api.get("/v1/me").status_code==403,"Revocation missed")
            else:
                headers = {"origin":ORIGIN,"x-csrf-token":data["csrf"]}
                require(api.post("/v1/auth/logout",headers=headers).status_code==204,"Logout failed")
            require(api.get("/v1/me").status_code==401,"Session remained active")
        execute(cid,"REVOKE sentinel_event_writer FROM sentinel_runtime;")
        require(api.get("/ready").status_code==503,"Missing writer role went unnoticed")
        refused = api.get("/v1/auth/login")
        require(refused.status_code==503 and "set-cookie" not in refused.headers
                and "location" not in refused.headers,"Login did not fail closed")
        execute(cid,"GRANT sentinel_event_writer TO sentinel_runtime;")
        require(api.get("/ready").status_code==200,"Readiness did not recover")
    require(execute(cid,"SELECT count(*) FROM sentinel.audit WHERE allowed;")=="4",
            "Unexpected authorization audit count")
    events = execute(cid, """
        SELECT action, status, count(*) FROM sentinel.security_events
        GROUP BY action, status ORDER BY action, status;
    """)
    require(set(events.splitlines()) == {
        "challenge|302|2", "callback|302|2", "callback|401|2", "session|200|2",
        "session|403|1", "session|401|2", "logout|403|2", "logout|204|1"
    }, "Unexpected authentication audit results")
    execute(cid, """
        SET SESSION AUTHORIZATION sentinel_runtime;
        SET ROLE sentinel_event_writer;
        DO $test$
        BEGIN
            BEGIN
                DELETE FROM sentinel.security_events WHERE false;
                RAISE EXCEPTION 'Writer has delete permission';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            BEGIN
                PERFORM 1 FROM sentinel.security_events;
                RAISE EXCEPTION 'Writer has read permission';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
        END;
        $test$;
    """)


def verify_libraries(container: str) -> None:
    """Hash the actual files opened via the distribution's original classpath."""
    pins = artifacts((ROOT / "infrastructure/keycloak/otel.sha256").read_text(encoding="ascii"))
    base = "/opt/keycloak/lib/lib/main/io.opentelemetry."
    paths = [base + name.replace("1.67.0", "1.62.0") for name in pins]
    expected = [f"{digest}  {path}" for (digest, _), path in zip(pins.values(), paths, strict=True)]
    actual = docker("exec", container, "sha256sum", *paths).stdout.splitlines()
    require(actual == expected, "Keycloak runtime library mismatch")
    print("PASS 14 runtime OpenTelemetry classpath checksums", flush=True)


def verify(*, candidate=None):
    if candidate is not None:
        require(re.fullmatch(r"(?:sha256:)?[0-9a-f]{12,64}", candidate), "Invalid candidate ID")
    pg = image("postgres","16-alpine")
    with TemporaryDirectory(prefix="sentinel-check-") as path:
        root = Path(path)
        if candidate is None:
            iid = root / "keycloak.id"
            subprocess.run(["docker", "build", "--network", "none", "--iidfile", str(iid),
                            str(ROOT / "infrastructure" / "keycloak")], check=True, timeout=300)
            candidate = iid.read_text(encoding="ascii").strip()
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", candidate), "Missing Keycloak build ID")
        print("Using optimized Keycloak", candidate, flush=True)
        users, grants = provision(root)
        ctx = ssl.create_default_context(cafile=root/"idp"/"tls.crt")
        with database(root,pg) as cid, keycloak(root,candidate) as kc:
            verify_libraries(kc)
            print("Applying migrations and provisioning synthetic grants",flush=True)
            port = seed(cid,root,grants)
            print("Waiting for Keycloak HTTPS discovery",flush=True)
            wait_for_realm(ctx)
            print("Checking browser sessions and PostgreSQL authorization",flush=True)
            exercise(root,cid,port,users,grants,ctx)
    print("PASS FastAPI HTTPS, Keycloak, two tenants, callback replay, CSRF, revocation, logout and denial auditing")


if __name__ == "__main__":
    try:
        verify()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Docker {exc.cmd[1]} failed (exit {exc.returncode}). Check images, port 8443 and Docker access.")
    except RuntimeError as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit("Identity check failed: "+type(exc).__name__)

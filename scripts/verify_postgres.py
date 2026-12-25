"""Run a disposable, offline PostgreSQL acceptance check using a local image."""
from pathlib import Path
import re
import subprocess
import sys
from time import monotonic, sleep
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]


def docker(*args, stdin=None, check=True):
    return subprocess.run(["docker", *args], input=stdin, text=True,
                          capture_output=True, timeout=60, check=check)


def verify():
    image = docker("image", "inspect", "postgres:16-alpine",
                   "--format", "{{range .RepoDigests}}{{println .}}{{end}}").stdout
    digest = next((line for line in image.splitlines()
                   if re.fullmatch(r"(?:docker.io/library/)?postgres@sha256:[0-9a-f]{64}",line)), None)
    if not digest:
        raise RuntimeError("Pull the official postgres:16-alpine image first")
    print("Local image", digest, flush=True)
    files = ["migrations/001_foundation.sql", "migrations/002_browser_identity.sql",
             "tests/integration/tenant_isolation.sql"]
    sql = "\n".join((ROOT / file).read_text(encoding="utf-8") for file in files)
    # No host mounts, external network, persistent data or published ports.
    cid = docker("run","--detach","--rm","--pull=never","--network=none",
                 "--name","sentinel-check-"+uuid4().hex,
                 "--memory=512m","--cpus=1","--security-opt=no-new-privileges",
                 "--tmpfs","/var/lib/postgresql/data:rw,size=256m",
                 "--env","PGDATA=/var/lib/postgresql/data/check",
                 "--user","postgres","--cap-drop=ALL","--entrypoint","sh",digest,
                 "-ec",'export POSTGRES_PASSWORD="$(head -c 48 /dev/urandom | base64)"; '
                 'exec docker-entrypoint.sh postgres').stdout.strip()
    if not re.fullmatch("[a-f0-9]{64}",cid):
        raise RuntimeError("Unexpected container identifier")
    try:
        deadline = monotonic()+60
        while docker("exec",cid,"pg_isready","-h","127.0.0.1","-U","postgres",
                     check=False).returncode:
            if monotonic() >= deadline:
                raise RuntimeError("Disposable database did not become ready")
            sleep(1)
        result = docker("exec","-i",cid,"psql","-X","-qAt","-v","ON_ERROR_STOP=1",
                        "-U","postgres","-d","postgres",stdin=sql)
        if not result.stdout.strip().endswith("PASS tenant isolation"):
            raise RuntimeError("Missing SQL verification result")
        print("PASS migrations 001 and 002, identity mapping, RLS, audit and revocation")
    finally:
        docker("stop",cid)


if __name__ == "__main__":
    try:
        verify()
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.stderr.strip() or "Docker command failed")

"""Owner-run cold start of a fresh private Compose project."""
import argparse
import json
import os
import re
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from scripts.identity_fixture import certificate
from scripts.verify_postgres import ROOT


def diagnose(logs: str) -> str:
    """Classify startup errors without copying untrusted logs into the console."""
    signatures = {
        "optimized": "optimized build mismatch",
        "unknown option": "unrecognized command option",
        "read-only file system": "write attempted on read-only filesystem",
        "permission denied": "filesystem permission denied",
        "accessdeniedexception": "access denied",
        "certificate": "TLS certificate configuration",
        "outofmemory": "memory exhausted",
        "failed to obtain jdbc": "database connection failed",
        "unknownhostexception": "hostname resolution failed",
    }
    lower = logs.lower()
    causes = [label for phrase,label in signatures.items() if phrase in lower]
    codes = sorted(set(re.findall(r"\b(?:KC|ISPN|HHH|SQLSTATE)[0-9]{4,8}\b",logs)))
    return ", ".join(causes + codes[:5]) or "no recognized error signature"


def run_check(directory: Path, *, scan_images=False):
    project = "sentinelcheck" + uuid4().hex
    (directory/"db").mkdir()
    certificate(directory/"db")
    certificate(directory)
    (directory/"pg_bootstrap").write_text(secrets.token_urlsafe(36),encoding="ascii")
    env = {key:value for key,value in os.environ.items()
           if not key.upper().startswith("COMPOSE_")}
    env["SENTINEL_SECRET_DIR"] = str(directory)
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"

    def compose(*args, sql=None):
        return subprocess.run(["docker","compose","-p",project,"-f",str(ROOT/"compose.yaml"),
                               *args],env=env,text=True,input=sql,check=True,
                              stdout=subprocess.PIPE,timeout=300).stdout

    config = json.loads(compose("config","--format","json"))
    if config["name"] != project or set(config["services"]) != {"postgres","keycloak"}:
        raise RuntimeError("Unexpected project configuration")
    for name,service in config["services"].items():
        if any(not mount.startswith("/") for mount in service.get("tmpfs", [])):
            raise RuntimeError("Invalid tmpfs target. Keep comma-separated mount options in one YAML string.")
        if service.get("ports") or service.get("privileged"):
            raise RuntimeError("Unsafe Compose settings")
        if name in ("keycloak", "postgres"):
            build = service["build"]
            context = ROOT/"infrastructure"/name
            if (Path(build["context"]).resolve() != context.resolve()
                    or build.get("network") != "none" or build.get("dockerfile") != "Dockerfile"
                    or service.get("image")):
                raise RuntimeError("Unexpected service build")
            source = (context/"Dockerfile").read_text(encoding="utf-8")
            repo = "quay.io/keycloak/keycloak" if name == "keycloak" else "postgres"
            if not re.fullmatch(rf"FROM {re.escape(repo)}@sha256:[a-f0-9]{{64}}", source.splitlines()[0]):
                raise RuntimeError("Expected pinned base")
        if not all(config["networks"][n].get("internal") for n in service["networks"]):
            raise RuntimeError("Expected private networks")
    for resource in [*config["volumes"].values(), *config["networks"].values()]:
        if resource.get("external") or not resource["name"].startswith(project+"_"):
            raise RuntimeError("Expected disposable project-owned resources")
    try:
        print("Building non-root PostgreSQL and optimized Keycloak",flush=True)
        compose("build","postgres","keycloak")
        try:
            compose("up","--no-build","--pull","never","--wait","--wait-timeout","200")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            for name in ("keycloak","postgres"):
                try:
                    logs = compose("logs","--no-color","--no-log-prefix","--tail","80",name)
                    print(f"{name} diagnostic: {diagnose(logs)}",file=sys.stderr)
                except (subprocess.SubprocessError,UnicodeError):
                    print(f"{name} diagnostics unavailable",file=sys.stderr)
            raise
        print("PASS private Compose startup and health checks")
        files = ["migrations/001_foundation.sql","migrations/002_browser_identity.sql",
                 "migrations/003_security_events.sql","tests/integration/tenant_isolation.sql"]
        script = "\n".join((ROOT/name).read_text(encoding="utf-8") for name in files)
        output = compose("exec","-T","postgres","psql","-X","-qAt","-v","ON_ERROR_STOP=1",
                         "-U","postgres","-d","sentinelai",sql=script)
        if not output.strip().endswith("PASS tenant isolation"):
            raise RuntimeError("Missing SQL result")
        if scan_images:
            from scripts.verify_supply_chain import scan
            clean = True
            for name in ("postgres", "keycloak"):
                ref = compose("images", "-q", name).strip()
                if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{12,64}", ref):
                    raise RuntimeError("Missing running image ID")
                print("Runtime scan", name, flush=True)
                clean = scan(ref) and clean
                if name == "keycloak":
                    from scripts.verify_identity import verify
                    print("Checking login, revocation and audit using the same image", flush=True)
                    verify(candidate=ref)
            if not clean:
                raise RuntimeError("REVIEW runtime images, see scanner findings above")
    finally:
        compose("down","--volumes","--rmi","local","--timeout","30")
    print("PASS isolated Compose database migrations, tenant isolation and cleanup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scan", action="store_true")
    args = parser.parse_args()
    try:
        with TemporaryDirectory(prefix="sentinel-compose-") as folder:
            run_check(Path(folder), scan_images=args.scan)
    except RuntimeError as exc:
        sys.exit(str(exc))
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Docker {exc.cmd[1]} failed with exit {exc.returncode}")
    except Exception as exc:
        sys.exit("Verification incomplete: " + type(exc).__name__)

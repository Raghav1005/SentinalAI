"""Owner-run cold start of a fresh private Compose project."""
import argparse
from contextlib import contextmanager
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


TEMURIN = "eclipse-temurin@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7"


@contextmanager
def patched_java(directory):
    """Only send a Dockerfile on stdin. No checkout, credentials or Keycloak files."""
    tag = "sentinel-jre-check-" + uuid4().hex + ":trial"
    iid = directory/"java.id"
    recipe = f"""FROM {TEMURIN}
USER root
RUN apt-get -o APT::Update::Error-Mode=any update && DEBIAN_FRONTEND=noninteractive apt-get --no-remove --no-install-recommends -y upgrade && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN set -eu; for pkg in passwd login; do version="$(dpkg-query -W -f='${{Version}}' "$pkg")"; echo "$pkg $version"; dpkg --compare-versions "$version" ge '1:4.13+dfsg1-4ubuntu3.4' || exit 1; done
USER 1000:0
"""
    subprocess.run(["docker", "build", "--no-cache", "--iidfile", str(iid),
                    "--tag", tag, "-"], input=recipe, text=True, check=True, timeout=900)
    built = iid.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", built):
        raise RuntimeError("Missing patched Java image ID")
    def matches():
        result = subprocess.run(["docker", "image", "inspect", tag],
                                capture_output=True, text=True, timeout=30, check=True)
        image, = json.loads(result.stdout)
        return image["Id"] == built or any(
            ref.endswith("@"+built) for ref in image.get("RepoDigests") or ())
    if not matches():
        raise RuntimeError("Patched Java image identity changed")
    try:
        print("Temporary patched Java image", built, flush=True)
        yield tag
    finally:
        if matches():
            subprocess.run(["docker", "image", "rm", tag], check=True, timeout=90)


def java_candidate(directory: Path, runtime=None):
    """Build a trial from a resolved public JRE digest in a secret-free context."""
    if runtime is None:
        subprocess.run(["docker", "pull", TEMURIN], check=True, timeout=600)
        runtime = TEMURIN
    elif not re.fullmatch("sentinel-jre-check-[0-9a-f]{32}:trial", runtime):
        raise RuntimeError("Invalid temporary runtime")
    print("Trial Java runtime", runtime, flush=True)
    context = directory/"trial"
    context.mkdir()
    original = (ROOT/"infrastructure/keycloak/Dockerfile").read_text()
    (context/"Dockerfile").write_text(original.rstrip() + f"""
FROM {runtime}
COPY --from=0 --chown=1000:0 /opt/keycloak/ /opt/keycloak/
ENV HOME=/opt/keycloak
WORKDIR /opt/keycloak
USER 1000:0
RUN test -x /opt/keycloak/bin/kc.sh && command -v bash && command -v grep && java -version
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
""", encoding="utf-8")
    override = directory/"trial.json"
    override.write_text(json.dumps({"services": {"keycloak": {"build": {
        "context": context.as_posix(), "network": "none", "pull": False}}}}))
    return override


def run_check(directory: Path, *, scan_images=False, trial=False, runtime=None):
    project = "sentinelcheck" + uuid4().hex
    (directory/"db").mkdir()
    certificate(directory/"db")
    certificate(directory)
    (directory/"pg_bootstrap").write_text(secrets.token_urlsafe(36),encoding="ascii")
    env = {key:value for key,value in os.environ.items()
           if not key.upper().startswith("COMPOSE_")}
    env["SENTINEL_SECRET_DIR"] = str(directory)
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"
    extra = ["-f", str(java_candidate(directory, runtime))] if trial else []

    def compose(*args, sql=None):
        return subprocess.run(["docker","compose","-p",project,"-f",str(ROOT/"compose.yaml"),
                               *extra,*args],env=env,text=True,input=sql,check=True,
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
            if trial and name == "keycloak":
                context = directory/"trial"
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
        if scan_images or trial:
            from scripts.verify_supply_chain import scan
            clean = True
            for name in ("postgres", "keycloak"):
                ref = compose("images", "-q", name).strip()
                if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{12,64}", ref):
                    raise RuntimeError("Missing running image ID")
                print("Runtime scan", name, flush=True)
                clean = scan(ref) and clean
                if trial and name == "keycloak":
                    from scripts.verify_identity import verify
                    print("Checking trial login, revocation and audit using the same image", flush=True)
                    verify(candidate=ref)
            if not clean:
                raise RuntimeError("REVIEW runtime images, see scanner findings above")
    finally:
        compose("down","--volumes","--rmi","local","--timeout","30")
    print("PASS isolated Compose database migrations, tenant isolation and cleanup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scan", action="store_true")
    parser.add_argument("--trial-java", action="store_true",
                        help="Pull the trial JRE, build and scan both services, then test OIDC")
    parser.add_argument("--patched-java", action="store_true",
                        help="Verify a disposable patched Java base, scan and test OIDC")
    args = parser.parse_args()
    try:
        with TemporaryDirectory(prefix="sentinel-compose-") as folder:
            if args.patched_java:
                with patched_java(Path(folder)) as runtime:
                    run_check(Path(folder), trial=True, runtime=runtime)
            else:
                run_check(Path(folder), scan_images=args.scan, trial=args.trial_java)
    except RuntimeError as exc:
        sys.exit(str(exc))
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Docker {exc.cmd[1]} failed with exit {exc.returncode}")
    except Exception as exc:
        sys.exit("Verification incomplete: " + type(exc).__name__)

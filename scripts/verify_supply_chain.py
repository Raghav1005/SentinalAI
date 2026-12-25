"""Opt-in Phase 1 advisory checks for public packages and local base images."""
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

import httpx
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts.verify_runtime import ROOT, CONSTRAINTS, pins

LOCK = ROOT / "infrastructure" / "requirements-win-py313.lock"


def release(data, name, version, tags):
    """Select the best matching non-yanked wheel for this interpreter."""
    if (canonicalize_name(data["info"]["name"]) != name or
            Version(data["info"]["version"]) != Version(version)):
        raise ValueError("Release mismatch")
    issues = data["vulnerabilities"]
    if not isinstance(issues, list):
        raise ValueError("Missing advisory list")
    ids = [issue["id"] for issue in issues if not issue.get("withdrawn")]
    if any(not re.fullmatch(r"[A-Za-z0-9-]{1,80}", item) for item in ids):
        raise ValueError("Malformed advisory")
    candidates = []
    for artifact in data["urls"]:
        if artifact["packagetype"] != "bdist_wheel" or artifact["yanked"] is not False:
            continue
        project, ver, _, supported = parse_wheel_filename(artifact["filename"])
        rank = min((tags[t] for t in supported if t in tags), default=None)
        if project != name or ver != Version(version) or rank is None:
            continue
        digest = artifact["digests"]["sha256"]
        if not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("Malformed wheel hash")
        candidates.append((rank, digest))
    if not candidates:
        raise ValueError("No compatible wheel")
    return min(candidates)[1], ids


def dependencies(client, versions, tags, target):
    rows = []
    clean = True
    for name, version in versions.items():
        try:
            response = client.get(f"https://pypi.org/pypi/{name}/{version}/json")
            response.raise_for_status()
            digest, ids = release(response.json(), name, version, tags)
            row = f"{name}=={version} --hash=sha256:{digest}"
            if name == "starlette" and row not in (ROOT/"infrastructure/starlette.txt").read_text().splitlines():
                raise ValueError("Starlette hash mismatch")
            if ids:
                print("REVIEW", name, version, *ids)
                clean = False
            rows.append(row)
        except httpx.ConnectError:
            print("INCOMPLETE PyPI connection failed at", name)
            return False
        except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError) as exc:
            print("INCOMPLETE", name, version, type(exc).__name__)
            clean = False
    print("Release metadata checked", len(rows), "of", len(versions))
    if not clean or not rows:
        return False
    content = "--only-binary :all:\n--require-hashes\n" + "\n".join(sorted(rows)) + "\n"
    with TemporaryDirectory() as folder:
        candidate = Path(folder)/"requirements.txt"
        candidate.write_text(content, encoding="ascii")
        # Force pip to verify downloaded archives, even for installed versions.
        subprocess.run([sys.executable, "-m", "pip", "--isolated", "download",
                        "--disable-pip-version-check", "--index-url", "https://pypi.org/simple",
                        "--dest", folder, "-r", str(candidate)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)
    if target.exists():
        if target.read_text(encoding="ascii") != content:
            print("REVIEW existing wheel lock differs, left unchanged")
            return False
    else:
        with target.open("x", encoding="ascii", newline="\n") as output:
            output.write(content)
    print("PASS wheel hashes and PyPI advisory check")
    return True


def images():
    for service, repo in (("postgres", "postgres"), ("keycloak", "quay.io/keycloak/keycloak"),
                          ("keycloak", "eclipse-temurin"), ("keycloak", "alpine")):
        pattern = rf"^FROM ({re.escape(repo)}@sha256:[0-9a-f]{{64}})(?: AS [a-z]+)?$"
        ref, = re.findall(pattern, (ROOT/"infrastructure"/service/"Dockerfile").read_text(), re.MULTILINE)
        yield ref


def scan(ref):
    print("Scanning", ref, flush=True)
    try:
        subprocess.run(["docker", "image", "inspect", ref], check=True,
                       capture_output=True, timeout=30)
        result = subprocess.run(["docker", "scout", "cves", "--exit-code", "--locations", "local://"+ref],
                                timeout=900)
    except subprocess.TimeoutExpired:
        print("INCOMPLETE Docker command timed out", ref)
        return False
    except (OSError, subprocess.SubprocessError):
        print("INCOMPLETE local image inspection or scanner unavailable")
        return False
    print({0: "PASS", 2: "REVIEW vulnerabilities reported"}.get(
        result.returncode, "INCOMPLETE scanner error"), ref)
    return result.returncode == 0


def main() -> int:
    if sys.platform != "win32" or sys.version_info[:2] != (3, 13) or sys.prefix == sys.base_prefix:
        print("Use the Windows Python 3.13 virtual environment")
        return 1
    try:
        with httpx.Client(trust_env=False, timeout=15, follow_redirects=False) as client:
            ok = dependencies(client, pins(CONSTRAINTS.read_text()),
                              {t: i for i, t in enumerate(sys_tags())}, LOCK)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("INCOMPLETE dependency lock", type(exc).__name__)
        ok = False
    for ref in images():
        ok = scan(ref) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

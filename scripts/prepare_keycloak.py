"""Fetch only pinned public Maven artifacts for the offline Keycloak build."""
from hashlib import sha256
from pathlib import Path
import re
from tempfile import TemporaryDirectory

import httpx

ROOT = Path(__file__).resolve().parents[1] / "infrastructure" / "keycloak"
BASE = "https://repo.maven.apache.org/maven2/io/opentelemetry"


def artifacts(lock: str) -> dict[str, tuple[str, str]]:
    result = {}
    for line in lock.splitlines():
        match = re.fullmatch(
            r"([0-9a-f]{64})  (opentelemetry-[a-z-]+)-(1\.67\.0(?:-alpha)?)\.jar", line)
        if not match:
            raise ValueError("Invalid Keycloak dependency pin")
        digest, name, version = match.groups()
        filename = f"{name}-{version}.jar"
        if filename in result:
            raise ValueError("Duplicate dependency")
        result[filename] = (digest, f"{BASE}/{name}/{version}/{filename}")
    if len(result) != 14 or "opentelemetry-api-1.67.0.jar" not in result:
        raise ValueError("Incomplete dependency set")
    return result


def prepare(root: Path, client: httpx.Client) -> None:
    pins = artifacts((root / "otel.sha256").read_text(encoding="ascii"))
    target = root / "jars"
    if target.is_symlink() or target.is_junction():
        raise ValueError("Unexpected cache path")
    target.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=target) as folder:
        for filename, (digest, url) in pins.items():
            path = target / filename
            if path.is_symlink() or path.exists():
                if path.is_symlink() or sha256(path.read_bytes()).hexdigest() != digest:
                    raise ValueError(f"Unexpected cached artifact: {filename}")
                continue
            temp = Path(folder) / filename
            hasher = sha256()
            with client.stream("GET", url) as response, temp.open("xb") as output:
                response.raise_for_status()
                for chunk in response.iter_bytes(65536):
                    if output.tell() + len(chunk) > 4 * 1024**2:
                        raise ValueError("Oversized Maven artifact")
                    hasher.update(chunk)
                    output.write(chunk)
            if hasher.hexdigest() != digest:
                raise ValueError(f"Checksum mismatch: {filename}")
            temp.rename(path)


if __name__ == "__main__":
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=30) as client:
        prepare(ROOT, client)
    print("PASS Keycloak OpenTelemetry artifact checksums")

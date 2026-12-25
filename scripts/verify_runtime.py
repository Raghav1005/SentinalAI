"""Offline integrity and drift check for the Windows Phase 1 development venv."""
import base64
from hashlib import file_digest
from importlib import metadata
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
CONSTRAINTS = ROOT / "infrastructure" / "constraints-win-py313.txt"


def pins(text: str) -> dict[str, str]:
    result = {}
    for row in text.splitlines():
        if not row or row.startswith("#"):
            continue
        if not re.fullmatch(r"[a-z0-9-]+==[0-9][A-Za-z0-9.]*", row):
            raise ValueError("Expected an exact public version")
        name, version = row.split("==")
        if name in result:
            raise ValueError("Duplicate constraint")
        result[name] = version
    if not result:
        raise ValueError("Empty constraints")
    return result


def verify_files(dist, prefix: Path) -> int:
    checked = 0
    for entry in dist.files or ():
        digest = entry.hash
        if digest is None:
            if entry.name == "RECORD" or entry.suffix == ".pyc":
                continue
            raise ValueError("Missing installed file hash")
        target = Path(entry.locate()).resolve(strict=True)
        if not target.is_relative_to(prefix) or digest.mode != "sha256":
            raise ValueError("Unexpected file location or digest")
        with target.open("rb") as stream:
            actual = file_digest(stream, "sha256").digest()
        if base64.urlsafe_b64encode(actual).rstrip(b"=").decode("ascii") != digest.value:
            raise ValueError("Installed file mismatch")
        checked += 1
    if not checked:
        raise ValueError("No installed file hashes")
    return checked


def main() -> int:
    if (sys.platform != "win32" or sys.version_info[:2] != (3, 13)
            or sys.prefix == sys.base_prefix or sys.maxsize <= 2**32):
        print("Expected an isolated Windows x64 Python 3.13 environment")
        return 1
    versions = pins(CONSTRAINTS.read_text(encoding="ascii"))
    prefix = Path(sys.prefix).resolve()
    count = 0
    for name, version in versions.items():
        try:
            dist = metadata.distribution(name)
            if dist.version != version:
                raise ValueError("Version drift")
            count += verify_files(dist, prefix)
        except (metadata.PackageNotFoundError, OSError, ValueError) as exc:
            print("Runtime verification failed for", name, type(exc).__name__)
            return 1
    print(f"PASS {len(versions)} pinned versions and {count} installed file hashes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

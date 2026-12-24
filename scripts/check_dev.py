"""Run the preflight with temporary synthetic credentials."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SENTINEL_")}
    for line in (root / ".env.example").read_text().splitlines():
        if line.startswith("SENTINEL_"):
            key, value = line.split("=", 1)
            env[key] = value
    with TemporaryDirectory() as folder:
        env["SENTINEL_SECRET_DIR"] = folder
        for name in ("db_password", "oidc_client_secret"):
            (Path(folder) / name).write_text(secrets.token_urlsafe(32), encoding="ascii")
        return subprocess.run([sys.executable, "-m", "app.main"], cwd=root, env=env).returncode


if __name__ == "__main__":
    sys.exit(main())

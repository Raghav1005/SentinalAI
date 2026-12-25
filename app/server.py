"""Single-process development HTTPS listener. Never trust proxy headers."""
from pathlib import Path
from importlib.metadata import version
import sys

import uvicorn

from app.api import create_app
from app.core.config import load_settings


def server(app, tls: Path) -> uvicorn.Server:
    cert, key = tls / "tls.crt", tls / "tls.key"
    if not tls.is_absolute() or any(p.is_symlink() or not p.is_file() for p in (cert, key)):
        raise ValueError("Missing or unsafe HTTPS credentials")
    return uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=9443, workers=1, http="h11", ws="none",
        ssl_certfile=str(cert), ssl_keyfile=str(key), lifespan="on",
        access_log=False, log_config=None, proxy_headers=False, server_header=False,
        limit_concurrency=64, backlog=64, timeout_keep_alive=5,
        timeout_graceful_shutdown=15, h11_max_incomplete_event_size=16384))


def main() -> int:
    import os
    try:
        if version("starlette") != "1.11.2":
            print("HTTPS startup refused. Install the pinned Starlette wheel.", file=sys.stderr)
            return 1
        load_settings()
        root = Path(os.environ["SENTINEL_SECRET_DIR"])
        app = create_app(database_ca=root/"db"/"tls.crt", issuer_ca=root/"idp"/"tls.crt")
        listener = server(app, root/"api")
        listener.run()
        return 0 if listener.started else 1
    except Exception as exc:
        print("HTTPS startup failed", type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

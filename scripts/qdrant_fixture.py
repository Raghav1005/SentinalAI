"""Ephemeral loopback TLS Qdrant with separate read and write keys."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
from time import monotonic, sleep

from qdrant_client import QdrantClient
from qdrant_client.http.exceptions import ResponseHandlingException

from scripts.identity_fixture import certificate
from scripts.verify_identity import service, docker, require, ROOT
from scripts.verify_supply_chain import scan


@contextmanager
def qdrant(folder: Path, *, scan_image=False):
    iid = folder.parent / "qdrant.id"
    subprocess.run(["docker", "build", "--network", "none", "--iidfile", str(iid),
                    str(ROOT / "infrastructure/qdrant")], check=True, timeout=300)
    image = iid.read_text(encoding="ascii").strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "Invalid build ID")
    if scan_image:
        require(scan(image), "Qdrant scan failed")
    folder.mkdir(mode=0o700)
    certificate(folder)
    write, read = secrets.token_urlsafe(36), secrets.token_urlsafe(36)
    config = dict(telemetry_disabled=True, service=dict(
        enable_tls=True, api_key=write, read_only_api_key=read, grpc_port=None),
        tls=dict(cert="/fixture/tls.crt", key="/fixture/tls.key"))
    (folder / "config.yaml").write_text(json.dumps(config), encoding="utf8")
    with service("--memory=768m", "--user", "1000:1000", "--read-only", "--pids-limit=160",
                 "-p", "127.0.0.1::6333", "--tmpfs", "/tmp",
                 "--tmpfs", "/qdrant/storage:uid=1000,gid=1000,size=256m",
                 "--tmpfs", "/qdrant/snapshots:uid=1000,gid=1000,size=64m",
                 "--mount", f"type=bind,src={folder},dst=/fixture,readonly",
                 "--entrypoint", "/qdrant/qdrant", image, "--config-path", "/fixture/config.yaml",
                 "--disable-telemetry") as cid:
        address = docker("port", cid, "6333/tcp").stdout.strip()
        require(re.fullmatch(r"127\.0\.0\.1:\d+", address), "Invalid Qdrant binding")
        context = ssl.create_default_context(cafile=folder / "tls.crt")
        clients = [QdrantClient(url="https://" + address, api_key=key, timeout=5,
                                check_compatibility=False, verify=context, trust_env=False)
                   for key in (write, read)]
        try:
            deadline = monotonic() + 30
            while True:
                try:
                    clients[1].get_collections()
                    break
                except ResponseHandlingException:
                    require(monotonic() < deadline, "Qdrant unavailable")
                    sleep(0.5)
            yield clients
        finally:
            for client in clients:
                client.close()

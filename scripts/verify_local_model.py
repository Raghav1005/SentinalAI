"""Read-only check of a local Ollama manifest and all referenced GGUF artifacts."""
import argparse
import asyncio
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from app.llm_gateway.gateway import _unique_fields
from app.llm_gateway.ollama import OllamaProvider

MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
CONFIG = "application/vnd.docker.container.image.v1+json"
LAYER = "application/vnd.ollama.image."


def require(ok):
    if not ok:
        raise ValueError("Invalid local model artifact")


def regular(root, *parts):
    path = root
    for part in parts:
        require(part not in {"", ".", ".."} and "/" not in part and "\\" not in part)
        path = path / part
        require(not path.is_symlink() and not path.is_junction())
    require(path.is_file())
    return path


def checked_file(path, size, expected, *, weights=False):
    limit = 32 * 1024**3 if weights else 1024**2
    require(type(size) is int and 0 < size <= limit and path.stat().st_size == size)
    digest = sha256()
    data = bytearray()
    length = 0
    with path.open("rb") as stream:
        while block := stream.read(1024**2):
            length += len(block)
            require(length <= size)
            if weights:
                if length == len(block):
                    require(block.startswith(b"GGUF"))
            else:
                data.extend(block)
            digest.update(block)
    require(length == size and digest.hexdigest() == expected)
    return data


def parse(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    require(isinstance(value, dict) and "remote_model" not in value and "remote_host" not in value)
    return value


def verify(root, provider):
    name, tag = provider.model.split(":")
    parts = name.split("/")
    if len(parts) == 1:
        parts.insert(0, "library")
    if len(parts) == 2:
        parts.insert(0, "registry.ollama.ai")
    path = regular(root, "manifests", *parts, tag)
    manifest = parse(checked_file(path, path.stat().st_size, provider.digest))
    require(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") == MANIFEST)
    layers = manifest.get("layers")
    require(isinstance(layers, list) and 1 <= len(layers) <= 16)
    config = manifest.get("config")
    require(isinstance(config, dict) and config.get("mediaType") == CONFIG)
    model_bytes = 0
    licenses = 0
    for entry in [config, *layers]:
        require(isinstance(entry, dict) and set(entry) == {"mediaType", "size", "digest"})
        kind = entry["mediaType"]
        if entry is not config:
            require(kind in {LAYER + key for key in ("model", "template", "params", "license")})
        pin = entry["digest"]
        require(isinstance(pin, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", pin))
        blob = regular(root, "blobs", pin.replace(":", "-"))
        weights = kind == LAYER + "model"
        raw = checked_file(blob, entry["size"], pin[7:], weights=weights)
        if entry is config:
            metadata = parse(raw)
            require(metadata.get("model_format") == "gguf")
            rootfs = metadata.get("rootfs")
            require(isinstance(rootfs, dict) and all(isinstance(item, dict) for item in layers)
                    and rootfs.get("diff_ids") == [item.get("digest") for item in layers])
        elif weights:
            require(model_bytes == 0)
            model_bytes = entry["size"]
        elif kind == LAYER + "license":
            licenses += 1
    require(model_bytes > 0)
    return dict(manifest=provider.digest, checked_blobs=len(layers)+1, model_bytes=model_bytes,
                license_layers=licenses, runtime_checked=False, generation=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("--expect", required=True)
    parser.add_argument("--root", type=Path, default=Path.home()/".ollama"/"models")
    parser.add_argument("--runtime", action="store_true", help="Check metadata on the running loopback service")
    args = parser.parse_args(argv)
    try:
        provider = OllamaProvider(args.model, args.expect)
        result = verify(args.root, provider)
        if args.runtime:
            result.update(asyncio.run(provider.verify_runtime()))
            result["runtime_checked"] = True
    except Exception:
        print("REVIEW local artifact or runtime verification failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

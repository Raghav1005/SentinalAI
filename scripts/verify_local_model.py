"""Read-only check of a local Ollama manifest and all referenced GGUF artifacts."""
import argparse
import asyncio
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Source:
    repository: str
    revision: str
    filename: str
    size: int
    sha256: str
    review: str


# Public LFS records. These identify files only and grant no provider access.
SOURCES = {
    "distilled-q4": Source(
        "Ma7ee7/Qwen3.8_4B_Distilled_GGUF", "1b99506d542df44e83b1d788d7d81fc6f2e9c9ee",
        "qwen3-4b-thinking-2507.Q4_K_M.gguf", 2497280320,
        "c8583db9d350e8ac0ab874dc5e032be8c2bf4834151241a22fa91d2cb96996eb",
        "dataset_terms_unresolved",
    ),
    "qwen25-q4": Source(
        "Qwen/Qwen2.5-1.5B-Instruct-GGUF", "91cad51170dc346986eccefdc2dd33a9da36ead9",
        "qwen2.5-1.5b-instruct-q4_k_m.gguf", 1117320736,
        "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
        "unqualified_candidate",
    ),
}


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


def verify(root, provider, *, source=None):
    name, tag = provider.model.split(":")
    parts = name.split("/")
    if len(parts) == 1:
        parts.insert(0, "library")
    if len(parts) == 2:
        parts.insert(0, "registry.ollama.ai")
    # New Ollama imports use a different registry name and config contract.
    modern = (parts[0] == "registry.ollama.ai" and
              (root / "manifests-v2" / "ollama.com" / Path(*parts[1:]) / tag).exists())
    if modern:
        require(source is not None and source == SOURCES["qwen25-q4"])
        path = regular(root, "manifests-v2", "ollama.com", *parts[1:], tag)
    else:
        path = regular(root, "manifests", *parts, tag)
    manifest = parse(checked_file(path, path.stat().st_size, provider.digest))
    require(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") == MANIFEST)
    layers = manifest.get("layers")
    require(isinstance(layers, list) and 1 <= len(layers) <= 16)
    config = manifest.get("config")
    require(isinstance(config, dict) and config.get("mediaType") == CONFIG)
    if modern:
        require(set(manifest) == {"schemaVersion", "mediaType", "config", "layers", "runner", "format"})
        require(manifest["runner"] == "llamacpp" and manifest["format"] == "gguf")
        require(len(layers) == 2 and all(isinstance(item, dict) for item in layers))
        require([item.get("mediaType") for item in layers] == [LAYER + "model", LAYER + "params"])
        require(layers[0].get("from") == source.filename)
    model_bytes = 0
    licenses = 0
    for entry in [config, *layers]:
        keys = {"mediaType", "size", "digest"}
        if modern and entry is layers[0]:
            keys.add("from")
        require(isinstance(entry, dict) and set(entry) == keys)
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
            if modern:
                require(metadata == dict(model_format="gguf", model_family="qwen2", model_families=["qwen2"],
                                         model_type="1.8B", file_type="Q4_K_M"))
                continue
            rootfs = metadata.get("rootfs")
            require(isinstance(rootfs, dict) and all(isinstance(item, dict) for item in layers)
                    and rootfs.get("diff_ids") == [item.get("digest") for item in layers])
        elif weights:
            require(model_bytes == 0)
            model_bytes = entry["size"]
            if source is not None:
                require(model_bytes == source.size and pin[7:] == source.sha256)
        elif modern:
            params = parse(raw)
            require(params == {"num_ctx": 4096, "temperature": 0}
                    and all(type(v) is int for v in params.values()))
        elif kind == LAYER + "license":
            licenses += 1
    require(model_bytes > 0)
    result = dict(manifest=provider.digest, checked_blobs=len(layers)+1, model_bytes=model_bytes,
                license_layers=licenses, runtime_checked=False, generation=False)
    if source is not None:
        result.update(source_match=True, repository=source.repository, revision=source.revision,
                      filename=source.filename, model_sha256=source.sha256, review=source.review)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model")
    parser.add_argument("--expect", required=True)
    parser.add_argument("--root", type=Path, default=Path.home()/".ollama"/"models")
    parser.add_argument("--runtime", action="store_true", help="Check metadata on the running loopback service")
    parser.add_argument("--source", choices=SOURCES, help="Compare weights with an offline publisher record")
    args = parser.parse_args(argv)
    try:
        provider = OllamaProvider(args.model, args.expect)
        result = verify(args.root, provider, source=SOURCES.get(args.source))
        if args.runtime:
            result.update(asyncio.run(provider.verify_runtime()))
            result["runtime_checked"] = True
    except Exception:
        print("REVIEW local artifact, publisher record or runtime verification failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

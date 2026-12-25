"""Fetch pinned public CPU models only. Never send application data."""
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from scripts.verify_pii import cached_weight, fetch
from app.rag.models import MODELS


def prepare(cache: Path) -> None:
    files = {"tokenizer.json": 2_000_000, "onnx/model.onnx": 100_000_000}
    with httpx.Client(trust_env=False, timeout=120) as client:
        for repo, revision, tokenizer, model in MODELS:
            for name, digest in zip(files, (tokenizer, model), strict=True):
                with TemporaryDirectory() as folder:
                    target = Path(folder) / Path(name).name
                    cached_weight(cache, target, digest, files[name], lambda: fetch(
                        client, name, target, repo=repo, revision=revision, files=files))
                print("Verified", repo, name, flush=True)


if __name__ == "__main__":
    prepare(Path(__file__).resolve().parents[1] / ".models")

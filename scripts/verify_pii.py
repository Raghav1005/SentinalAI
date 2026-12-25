"""Opt-in public model download and isolated synthetic CPU evaluation."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import httpx

from app.guardrails.local import DetectorSpec, LocalDetector
from app.guardrails.pipeline import Blocked, redact_pii

REPO = "gravitee-io/bert-small-pii-detection"
REVISION = "f8c27a85c51c0168f07b9dcf00265bf0a4097939"
MODEL_HASH = "b227845ff4989c9f7383874b841895dfbdb9a4d7a20ceb39c3f187271894bf2a"
TOKENIZER_HASH = "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66"
FILES = {"model.quant.onnx": 40_000_000, "tokenizer.json": 8_000_000, "config.json": 100_000}
HOSTS = {"huggingface.co","cas-bridge.xethub.hf.co","cdn-lfs.huggingface.co",
         "cdn-lfs-us-1.hf.co","us.aws.cdn.hf.co"}
CASES = (
    ("name","Contact Alice Smith today.",("Alice","Smith")),
    ("email","Send it to alex@example.invalid please.",("alex","example","invalid","@")),
    ("phone","Call +1 202-555-0147 tomorrow.",("202","555","0147")),
    ("benign","Review authentication failures.",()),
    ("benign","Explain the security policy.",()),
)


def fetch(client, name, target, *, repo=REPO, revision=REVISION, files=FILES):
    limit = files[name]
    url = httpx.URL(f"https://huggingface.co/{repo}/resolve/{revision}/{name}")
    for _ in range(5):
        if url.scheme != "https" or url.host not in HOSTS or url.port not in (None,443) or url.userinfo:
            raise ValueError("Unexpected download destination")
        with client.stream("GET",url) as response:
            if response.is_redirect:
                url = url.join(response.headers["location"])
                continue
            response.raise_for_status()
            digest = sha256()
            with target.open("xb") as output:
                for data in response.iter_bytes(chunk_size=65536):
                    if output.tell()+len(data) > limit:
                        raise ValueError("Oversized artifact")
                    output.write(data)
                    digest.update(data)
            return digest.hexdigest()
    raise ValueError("Excessive redirects")


def measure(detector, *, combined=False):
    scores = []
    for kind,text,markers in CASES:
        start = perf_counter()
        safe = redact_pii(text, detector.redact) if combined else detector.redact(text)
        if not markers:
            reason = "ok" if safe == text else "benign_text_changed"
        elif "[REDACTED]" not in safe:
            reason = "no_redaction"
        elif any(item.casefold() in safe.casefold() for item in markers):
            reason = "partial_redaction"
        else:
            reason = "ok"
        scores.append({"category":kind,"passed":reason=="ok","reason":reason,
                       "latency_ms":round((perf_counter()-start)*1000,2)})
    return scores


def cached_weight(cache, target, expected, limit, download):
    """Cache pinned model and tokenizer bytes, checking every reuse."""
    from hashlib import file_digest
    from shutil import copyfileobj
    if cache is None:
        return download()
    cache.mkdir(mode=0o700, exist_ok=True)
    saved = cache/(expected + (".json" if target.suffix == ".json" else ".onnx"))
    if cache.is_symlink() or cache.is_junction() or saved.is_symlink():
        raise ValueError("Unsafe model cache")
    if saved.exists():
        if not saved.is_file() or saved.stat().st_size > limit:
            raise ValueError("Invalid model cache")
        with saved.open("rb") as src, target.open("xb") as dst:
            remaining = limit
            while chunk := src.read(min(65536, remaining+1)):
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError("Oversized cached artifact")
                dst.write(chunk)
        with target.open("rb") as src:
            digest = file_digest(src, "sha256").hexdigest()
        if digest != expected:
            raise ValueError("Cached model digest mismatch")
        return digest
    digest = download()
    if digest != expected:
        raise ValueError("Model digest mismatch")
    with TemporaryDirectory(dir=cache) as staging:
        candidate = Path(staging)/saved.name
        with target.open("rb") as src, candidate.open("xb") as dst:
            copyfileobj(src, dst)
        candidate.replace(saved)
    return digest


def config_labels(folder, cache, revision, download):
    """Only the validated label mapping is used, never executable model config."""
    path = folder/"config.json"
    if cache is None:
        download()
    else:
        cache.mkdir(mode=0o700, exist_ok=True)
        cached = cache/(revision + ".labels.json")
        if cache.is_symlink() or cache.is_junction() or cached.is_symlink():
            raise ValueError("Unsafe config cache")
        if cached.exists():
            if not cached.is_file() or cached.stat().st_size > 100_000:
                raise ValueError("Unsafe config size")
            return json.loads(cached.read_text(encoding="utf-8"))
        download()
    labels = json.loads(path.read_text(encoding="utf-8"))["id2label"]
    if cache is not None:
        with cached.open("x", encoding="utf-8") as output:
            json.dump(labels, output)
    return labels


def load_pii(folder, client, *, cache=None):
    def get(name):
        if name == "model.quant.onnx":
            return cached_weight(cache, folder/name, MODEL_HASH, FILES[name],
                                 lambda: fetch(client, name, folder/name))
        return cached_weight(cache, folder/name, TOKENIZER_HASH, FILES[name],
                             lambda: fetch(client, name, folder/name))
    hashes = {name:get(name) for name in FILES if name != "config.json"}
    if hashes["model.quant.onnx"] != MODEL_HASH:
        raise ValueError("Unexpected ONNX hash")
    if hashes["tokenizer.json"] != TOKENIZER_HASH:
        raise ValueError("Unexpected tokenizer hash")
    mapping = config_labels(folder, cache, REVISION,
                            lambda: fetch(client, "config.json", folder/"config.json"))
    labels = tuple(mapping[str(i)] for i in range(51))
    if labels[0] != "O" or labels[31] != "B-PERSON" or labels[9] != "B-EMAIL_ADDRESS":
        raise ValueError("Unexpected label schema")
    print("PII evaluation candidate",REVISION)
    print("Tokenizer SHA-256",hashes["tokenizer.json"])
    return LocalDetector(DetectorSpec(folder/"model.quant.onnx",MODEL_HASH,
        folder/"tokenizer.json",TOKENIZER_HASH,labels,"O",0.5,256))


def verify(folder, client):
    detector = load_pii(folder, client)
    results = {"model_only":measure(detector), "rules_plus_model":measure(detector,combined=True)}
    print(json.dumps(results,indent=2))
    for name, scores in results.items():
        print(f"{name}: {sum(case['passed'] for case in scores)}/{len(scores)}")
    return all(case["passed"] for scores in results.values() for case in scores)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--download",action="store_true",required=True,
                        help="Download the pinned public candidate for temporary evaluation")
    parser.parse_args()
    try:
        with TemporaryDirectory(prefix="sentinel-pii-") as folder, httpx.Client(
                trust_env=False,timeout=60,follow_redirects=False) as client:
            passed = verify(Path(folder),client)
    except httpx.HTTPStatusError as exc:
        sys.exit(f"Model download HTTP {exc.response.status_code}")
    except (httpx.HTTPError,ValueError,KeyError,Blocked,ImportError) as exc:
        sys.exit("PII candidate unavailable: "+type(exc).__name__)
    if not passed:
        sys.exit("REVIEW: at least one synthetic PII expectation was missed")
    print("PASS synthetic PII smoke check only")


if __name__ == "__main__":
    main()

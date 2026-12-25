from hashlib import sha256

import httpx
import pytest

from scripts.prepare_keycloak import ROOT, artifacts, prepare


def test_release_lock():
    pins = artifacts((ROOT / "otel.sha256").read_text())
    assert len(pins) == 14
    for filename, (_, url) in pins.items():
        assert url.startswith("https://repo.maven.apache.org/maven2/io/opentelemetry/")
        assert url.endswith("/" + filename)
        assert ("-alpha" in filename) == ("-incubator" in filename)


def test_corrupt_lock():
    lock = (ROOT / "otel.sha256").read_text()
    for invalid in ("", lock + lock, lock.replace("1.67.0", "1.62.0"),
                    lock.replace("opentelemetry-api-", "../opentelemetry-api-")):
        with pytest.raises(ValueError):
            artifacts(invalid)


def test_verify_before_publish_and_recheck_cache(tmp_path):
    data = b"synthetic jar"
    pins = artifacts((ROOT / "otel.sha256").read_text())
    (tmp_path / "otel.sha256").write_text(
        "".join(f"{sha256(data).hexdigest()}  {name}\n" for name in pins))
    requests = []

    def serve(request):
        requests.append(request.url)
        return httpx.Response(200, content=b"changed" if len(requests) == 1 else data)

    with httpx.Client(transport=httpx.MockTransport(serve)) as client:
        with pytest.raises(ValueError, match="Checksum"):
            prepare(tmp_path, client)
        assert not list((tmp_path / "jars").iterdir())
        prepare(tmp_path, client)
        prepare(tmp_path, client)
        assert len(requests) == 15
        (tmp_path / "jars" / next(iter(pins))).write_bytes(b"changed")
        with pytest.raises(ValueError, match="cached"):
            prepare(tmp_path, client)
        assert len(requests) == 15

from hashlib import sha256
import json

import pytest

from app.llm_gateway.ollama import OllamaProvider
from scripts import verify_local_model as check


def fixture(root, *, weights=b"GGUFdata", config_update=None, extra=None):
    blobs = root / "blobs"
    blobs.mkdir()

    def store(raw, kind):
        pin = sha256(raw).hexdigest()
        (blobs / ("sha256-" + pin)).write_bytes(raw)
        return dict(mediaType=kind, size=len(raw), digest="sha256:" + pin)

    layers = [store(weights, check.LAYER + "model"), store(b"template", check.LAYER + "template")]
    if extra:
        layers.append(store(b"additional", check.LAYER + extra))
    config = dict(model_format="gguf", rootfs=dict(diff_ids=[item["digest"] for item in layers]))
    config.update(config_update or {})
    manifest = dict(schemaVersion=2, mediaType=check.MANIFEST, layers=layers,
                    config=store(json.dumps(config).encode(), check.CONFIG))
    path = root / "manifests" / "registry.ollama.ai" / "library" / "fixture" / "local"
    path.parent.mkdir(parents=True)
    path.write_bytes(json.dumps(manifest).encode())
    return OllamaProvider("fixture:local", sha256(path.read_bytes()).hexdigest())


def test_works_without_runtime(tmp_path, monkeypatch, capsys):
    provider = fixture(tmp_path, extra="license")
    monkeypatch.setattr(OllamaProvider, "verify_runtime", lambda _: pytest.fail("Unexpected HTTP"))
    assert check.main([provider.model, "--expect", provider.digest, "--root", str(tmp_path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["checked_blobs"] == 4 and result["license_layers"] == 1
    assert not result["runtime_checked"] and not result["generation"]


@pytest.mark.parametrize("change", [
    dict(weights=b"other"), dict(extra="model"), dict(extra="projector"),
    dict(config_update={"remote_host": "fixture.invalid"}),
    dict(config_update={"rootfs": {"diff_ids": []}}),
    dict(config_update={"model_format": "other"}),
])
def test_unapproved_manifest_shape(tmp_path, change):
    with pytest.raises(ValueError):
        check.verify(tmp_path, fixture(tmp_path, **change))


@pytest.mark.parametrize("raw", [b"GGUFdata", b"template"])
def test_modified_blob_stops_before_runtime(tmp_path, monkeypatch, capsys, raw):
    provider = fixture(tmp_path)
    blob = tmp_path / "blobs" / ("sha256-" + sha256(raw).hexdigest())
    blob.write_bytes(raw[:-1] + b"x")
    monkeypatch.setattr(OllamaProvider, "verify_runtime", lambda _: pytest.fail("Unexpected HTTP"))
    args = [provider.model, "--expect", provider.digest, "--root", str(tmp_path), "--runtime"]
    assert check.main(args) == 1
    captured = capsys.readouterr()
    assert not captured.out and str(tmp_path) not in captured.err


def test_wrong_expected_pin(tmp_path):
    provider = fixture(tmp_path)
    with pytest.raises(ValueError):
        check.verify(tmp_path, OllamaProvider(provider.model, "0" * 64))


def test_cli_metadata_only(tmp_path, monkeypatch, capsys):
    provider = fixture(tmp_path)

    async def metadata(self):
        return dict(context_tokens=4096, license_metadata=False)

    monkeypatch.setattr(OllamaProvider, "verify_runtime", metadata)
    monkeypatch.setattr(OllamaProvider, "_generate", lambda *_: pytest.fail("Unexpected generation"))
    assert check.main([provider.model, "--expect", provider.digest, "--root", str(tmp_path), "--runtime"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["runtime_checked"] and not result["generation"] and result["context_tokens"] == 4096


@pytest.mark.parametrize("name", check.SOURCES)
def test_source_match_reports_pending_review(tmp_path, monkeypatch, capsys, name):
    from dataclasses import replace

    provider = fixture(tmp_path)
    source = replace(check.SOURCES[name], size=8, sha256=sha256(b"GGUFdata").hexdigest())
    monkeypatch.setitem(check.SOURCES, name, source)
    args = [provider.model, "--expect", provider.digest, "--root", str(tmp_path), "--source", name]
    assert check.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["source_match"] and result["revision"] == source.revision
    assert result["review"] == source.review and not result["generation"]


@pytest.mark.parametrize("size,weights", [(8, b"GGUFfake"), (9, b"GGUFdata")])
def test_valid_manifest_wrong_source_stops_before_runtime(tmp_path, monkeypatch, capsys, size, weights):
    from dataclasses import replace

    provider = fixture(tmp_path)
    name = "distilled-q4"
    source = replace(check.SOURCES[name], size=size, sha256=sha256(weights).hexdigest())
    monkeypatch.setitem(check.SOURCES, name, source)
    monkeypatch.setattr(OllamaProvider, "verify_runtime", lambda _: pytest.fail("Unexpected HTTP"))
    args = [provider.model, "--expect", provider.digest, "--root", str(tmp_path), "--source", name]
    assert check.main(args + ["--runtime"]) == 1
    assert not capsys.readouterr().out


@pytest.mark.parametrize("data", [b"GGUFdata", b"GGUFfake", b"GGUF", b"BAD!data"])
def test_before_import_verifies_file_without_runtime(data, tmp_path, monkeypatch, capsys):
    from dataclasses import replace
    from scripts import verify_gguf

    name = "qwen25-q4"
    expected = data if data.startswith(b"BAD!") else b"GGUFdata"
    source = replace(check.SOURCES[name], size=len(expected), sha256=sha256(expected).hexdigest())
    monkeypatch.setitem(check.SOURCES, name, source)
    monkeypatch.setattr(OllamaProvider, "_client", lambda: pytest.fail("Unexpected HTTP"))
    path = tmp_path / "private.gguf"
    path.write_bytes(data)
    code = verify_gguf.main([str(path), "--source", name])
    output = capsys.readouterr()
    assert str(path) not in output.out + output.err
    if data == b"GGUFdata":
        report = json.loads(output.out)
        assert code == 0 and report["source_match"] and not report["generation"]
        assert report["review"] == "unqualified_candidate"
    else:
        assert code == 1 and not output.out

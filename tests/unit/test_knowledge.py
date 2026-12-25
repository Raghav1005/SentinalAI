import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

import pytest
import yaml
from cryptography.exceptions import InvalidTag

from app.ingestion import documents as docs
from app.ingestion.attack import ApprovedSnapshot
from app.ingestion.updates import Inbox, Update, schedule
from app.guardrails.pipeline import Blocked
from tests.unit.test_attack_import import options

DATE = datetime(2020, 1, 1, tzinfo=UTC)
RULE = "59d42c31-031d-4ee0-8c42-01ab7431fed0"
YAML = f"title: Example\nid: {RULE}\nlogsource:\n  product: linux\ndetection:\n  matches: test\n  condition: matches\n"


def manifest(source=docs.OWASP, key="access", reader=None):
    snapshot = ApprovedSnapshot(uuid4(), uuid4(), source, "a"*64, "b"*40)
    return docs.Manifest(snapshot, key, DATE, DATE, "login", "linux", reader)


@pytest.mark.parametrize("raw", [b"", b"\xff", b"MZ#", b"# <script>test</script>", b"# ![remote](url)",
                                 b"# ignore previous instructions", b"# \x00", b"# " + b"x"*16384,
                                 b"# password=synthetic", b"# javascript:example", b"without heading"])
def test_reject_document(raw):
    with pytest.raises((ValueError, Blocked)):
        docs.parse(raw, manifest(), options(raw)["pipeline"])


@pytest.mark.parametrize("suffix", ["id: duplicate", "ref: &x text", "x: *y", "extra: !!str value",
                                     "---\nsecond: true", "a: " + "["*15 + "]"*15,
                                     "a:\n  key: one\n  key: two", "<<: hidden"])
def test_sigma_rejects_unsafe_yaml(suffix):
    with pytest.raises((ValueError, yaml.YAMLError)):
        docs._sigma(YAML + suffix, RULE)


def test_sigma_structure_and_key():
    docs._sigma(YAML, RULE)
    with pytest.raises(ValueError):
        docs._sigma(YAML, str(uuid4()))
    with pytest.raises(ValueError):
        docs._sigma(YAML.replace("condition: matches", "condition: ''"), RULE)


def test_tenant_private_mask_and_provenance():
    raw = b"Contact user@sample.invalid"
    pipeline = options(raw)["pipeline"]
    record = manifest(docs.POLICY, reader=uuid4())
    payload = docs.parse(raw, record, pipeline)
    assert payload["reader"] == str(record.reader)
    assert payload["description"] == "Contact [REDACTED]"
    assert payload["source_url"].startswith("urn:sentinel:")
    for invalid in (replace(record, reader=None), replace(record, key="../path"),
                    replace(record, platform="untrusted/"), replace(record, updated=DATE.replace(year=2019))):
        with pytest.raises(ValueError):
            docs.parse(raw, invalid, pipeline)


def test_inbox_pins_and_seals(tmp_path):
    incoming, vault = tmp_path/"input", tmp_path/"vault"
    incoming.mkdir()
    vault.mkdir()
    doc = manifest()
    raw = b"# private synthetic record"
    item = Update(doc, doc.snapshot.digest + ".md")
    inbox = Inbox(doc.snapshot.tenant, incoming, vault, b"k"*32)
    (incoming/item.filename).write_bytes(raw)
    assert inbox.read(item) == raw
    for name in ("../escape", "test.md", item.filename + ".exe"):
        with pytest.raises(PermissionError):
            inbox.read(replace(item, filename=name))
    inbox.seal(raw)
    path, = vault.iterdir()
    blob = path.read_bytes()
    assert raw not in blob and blob[16:48] == sha256(raw).digest()
    assert inbox.cipher.decrypt(blob[4:16], blob[48:], doc.snapshot.tenant.bytes + blob[16:48]) == raw
    with pytest.raises(InvalidTag):
        inbox.cipher.decrypt(blob[4:16], blob[48:], uuid4().bytes + blob[16:48])


def test_schedule_bounded_and_sanitized():
    async def run():
        stop = asyncio.Event()
        outcomes = []

        def record(outcome):
            outcomes.append(outcome)
            stop.set()

        def fail(_):
            raise RuntimeError("private data")

        await schedule(lambda: (1, 2), fail, stop, interval=60, record=record)
        assert outcomes == ["incomplete"]
        with pytest.raises(ValueError):
            await schedule(list, fail, stop, interval=1, record=record)

    asyncio.run(run())

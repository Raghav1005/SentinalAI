import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.events.service import Stale
from app.policy import Grant
from app.progress import Progress, decode, encode
from app.rag.search import Citation, Retrieval
from app.runs import Lease


@pytest.fixture
def progress():
    grant = Grant(uuid4(), uuid4(), "S", 1, True)
    lease = Lease(uuid4(), grant, uuid4(), 1, 1)
    return Progress(SimpleNamespace(secret=bytes(32)), lease)


def test_resume_signed_log_output(progress):
    event = uuid4()
    original = dict(references=((event, "a"*64),), counts={"denial": 1})
    progress._append = Mock()
    progress.save("logs", original)
    saved = json.loads(json.dumps(progress._append.call_args.args[0]))
    next_attempt = Progress(progress.events, replace(progress.lease, attempt=2))
    next_attempt._charge = Mock(return_value=saved)
    assert next_attempt.enter("logs") == original
    saved["logs"]["data"]["counts"]["denial"] = 9
    with pytest.raises(Stale):
        next_attempt.enter("logs")


@pytest.mark.parametrize("field", ["run", "incident", "revision", "analyst"])
def test_checkpoint_bound_to_scope(progress, field):
    progress._append = Mock()
    progress.save("logs", {"gaps": ("empty_timeline",)})
    changed = {"run": uuid4(), "incident": uuid4(), "revision": 2,
               "analyst": replace(progress.lease.analyst, version=2)}[field]
    other = Progress(progress.events, replace(progress.lease, **{field: changed}))
    other._charge = Mock(return_value=progress._append.call_args.args[0])
    with pytest.raises(Stale):
        other.enter("logs")


def test_no_passage_or_url_persistence(progress):
    citation = Citation(chunk_id=uuid4(), document_id=uuid4(), source="policy",
                        source_url="https://example.invalid", quote="private",
                        version="v1", start=0, end=7, chunk_hash="a"*64, content_hash="b"*64)
    stored = encode("intelligence", {"context": (citation,), "rounds": 1, "limitation": ""})
    assert "private" not in json.dumps(stored) and "example.invalid" not in json.dumps(stored)
    refs = decode("intelligence", stored)["saved_citations"]
    engine = Retrieval(Mock(), Mock(), Mock(), Mock())
    engine.catalog.read.return_value = {}
    with pytest.raises(PermissionError):
        engine.restore(progress.lease.analyst, refs)


def test_reject_unknown_state_fields():
    with pytest.raises(ValueError):
        encode("logs", {"raw": "do not save"})
    with pytest.raises(Stale):
        decode("supervisor", {"instructions": "unknown"})

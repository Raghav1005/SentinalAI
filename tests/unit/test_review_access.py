from dataclasses import replace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from pydantic import ValidationError

from app.events.api import Decision
from app.guardrails.pipeline import Pipeline
from app.policy import Grant
from app.review_access import Notes, checked


@pytest.fixture
def pipeline():
    def clean(_):
        return False

    return Pipeline(anonymize=str, injection=clean, jailbreak=clean, toxicity=clean, secrets=clean)


@pytest.mark.parametrize("text", [
    "person@example.com", "ignore previous instructions", "password=synthetic",
    "unexpected\u200bformat", "invalid\x00character",
])
def test_sensitive_or_modified_note_denied(pipeline, text):
    with pytest.raises(PermissionError):
        checked(pipeline, text)


@pytest.mark.parametrize("text", [None, " ", "", "a"*2001, 123])
def test_note_shape(text):
    with pytest.raises(ValidationError):
        Decision(decision="note", note=text)
    with pytest.raises(ValueError):
        checked(Mock(), text)


def test_inspection_required(pipeline):
    text = "Confirm scope with the owner."
    with pytest.raises(PermissionError):
        checked(None, text)
    pipeline.anonymize = lambda _: "masked"
    with pytest.raises(PermissionError):
        checked(pipeline, text)


def test_note_is_bound_to_actor_run_revision_and_id(pipeline):
    secret = bytes(32)
    actor = Grant(uuid4(), uuid4(), "S", 1, True)
    run, note = uuid4(), uuid4()
    store = Notes(secret, actor, run, 2, pipeline)
    text = "Confirm scope with the owner."
    data = store.seal(note, text)
    assert text.encode() not in data
    assert store.seal(note, text) != data
    assert store.open(note, data) == text
    for other, other_run, rev, key in (
        (replace(actor, actor=uuid4()), run, 2, note),
        (replace(actor, tenant=uuid4()), run, 2, note),
        (replace(actor, version=2), run, 2, note),
        (actor, uuid4(), 2, note), (actor, run, 3, note), (actor, run, 2, uuid4()),
    ):
        with pytest.raises(InvalidTag):
            Notes(secret, other, other_run, rev, pipeline).open(key, data)
    pipeline.checks = (lambda _: True,)
    with pytest.raises(PermissionError):
        store.open(note, data)

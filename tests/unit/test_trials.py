"""Offline trial boundaries. The integration drill exercises the real gateway."""
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.evaluation import trials
from app.events.service import Stale
from app.policy import Grant


@pytest.fixture
def setup(monkeypatch):
    analyst = Grant(uuid4(), uuid4(), "S", 1, True)
    incident = uuid4()
    detail = dict(incident_id=str(incident), revision=1, status="open", alerts_truncated=False,
                  alerts=[dict(rule="ACCESS-1", unavailable=0)])
    events = SimpleNamespace(assigned=lambda *_: True, detail=lambda *_: detail)
    passage = SimpleNamespace(chunk_id=uuid4(), quote="Private policy text")
    state = SimpleNamespace(summary=passage.quote, uncertainty="extractive", prompts=[],
                            callback=lambda: None, options=[], detail=detail, events=events, passage=passage)

    def search(actor, query, *, options, source):
        assert actor == analyst and source == "policy"
        state.options.append(options)
        return SimpleNamespace(evidence=(passage,))

    engine = SimpleNamespace(search=search, validate=lambda *_: None, catalog=SimpleNamespace(factory=None),
                             pipeline=SimpleNamespace(inspect=lambda v: v))
    state.engine = engine

    class Gateway:
        def __init__(self, **kwargs):
            self.read = kwargs["read_authorized"]

        async def run(self, actor, key):
            state.prompts.append(json.loads(self.read(None, actor, key).text))
            state.callback()
            return state

    monkeypatch.setattr(trials, "SummaryGateway", Gateway)
    state.run = lambda arm: trials.run_trial(arm, engine, events, analyst, incident, 1, routes={})
    return state


def test_scoped_prompts(setup):
    setup.uncertainty = "insufficient"
    assert setup.run("model").outcome == "abstained"
    assert setup.prompts[0]["passages"] == [] and not setup.options
    setup.uncertainty = "extractive"
    for arm in ("dense", "hybrid", "reranked"):
        result = setup.run(arm)
        assert result.selected == setup.passage.chunk_id and setup.passage.quote not in repr(result)
    assert [(o.mode, o.rerank) for o in setup.options] == [("dense", 0), ("hybrid", 0), ("hybrid", 12)]
    assert all(set(p) == {"task", "question", "passages"} for p in setup.prompts)


@pytest.mark.parametrize("change", ["inactive", "truncated", "expired", "mixed", "unsafe"])
def test_no_dispatch(setup, change):
    if change == "inactive":
        setup.detail["status"] = "closed"
    elif change == "truncated":
        setup.detail["alerts_truncated"] = True
    elif change == "expired":
        setup.detail["alerts"][0]["unavailable"] = 1
    elif change == "mixed":
        setup.detail["alerts"].append(dict(rule="AUTH-1", unavailable=0))
    else:
        setup.engine.pipeline.inspect = lambda _: "changed"
    with pytest.raises(PermissionError):
        setup.run("model")
    assert not setup.prompts


def test_lost_assignment_or_revision(setup):
    setup.callback = lambda: setup.detail.update(revision=2)
    with pytest.raises(Stale):
        setup.run("dense")
    setup.detail["revision"] = 1
    setup.callback = lambda: setattr(setup.events, "assigned", lambda *_: False)
    with pytest.raises(PermissionError):
        setup.run("dense")


def test_no_invented_selection(setup):
    setup.summary = "fabrication"
    with pytest.raises(PermissionError):
        setup.run("dense")
    setup.summary = setup.passage.quote
    with pytest.raises(PermissionError):
        setup.run("model")


def test_verified_requires_action_support(setup, monkeypatch):
    monkeypatch.setattr(trials, "context_for", lambda *_: ((setup.passage,), set()))
    assert setup.run("refined").selected == setup.passage.chunk_id
    result = setup.run("verified")
    assert result.selected is None and result.outcome == "unsupported"


def test_graph_evidence_changed(setup, monkeypatch):
    key = str(setup.passage.chunk_id)
    report = dict(citations=[dict(chunk_id=key, chunk_hash="original")])
    monkeypatch.setattr(trials, "preview", lambda *a, **kw: dict(review="pending_review", report=report))
    setup.engine.catalog.read = lambda *_: {}
    with pytest.raises(PermissionError):
        setup.run("verified")
    setup.engine.catalog.read = lambda *_: {key: object()}
    monkeypatch.setattr(trials, "cite", lambda _: SimpleNamespace(chunk_hash="changed"))
    with pytest.raises(PermissionError):
        setup.run("verified")
    assert not setup.prompts

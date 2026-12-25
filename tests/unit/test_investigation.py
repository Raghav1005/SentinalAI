from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.events.service import Stale
from app.investigation import preview
from app.policy import Grant


@pytest.fixture
def case():
    service = Mock()
    user = Grant(uuid4(), uuid4(), "S", 1, True)
    incident = uuid4()
    service.context.tenant = user.tenant
    service.assigned.return_value = True
    service.detail.return_value = dict(incident_id=str(incident), revision=2, risk=70,
        status="open", alerts=[dict(rule="AUTH-1", unavailable=0)], alerts_truncated=False)
    service.timeline.return_value = [dict(event_id=str(uuid4()), fingerprint="a"*64,
        event_type="failure", message="private", source_ip="192.0.2.1")]
    return service, user, incident, 2


def test_preview_minimizes_data(case):
    result = preview(*case)
    assert result["counts"] == {"failure": 1}
    assert result["severity"] == "high" and result["review"] == "pending_review"
    assert "private" not in str(result) and "192.0.2.1" not in str(result)


@pytest.mark.parametrize("when", [0, 1])
def test_assignment_required_throughout(case, when):
    service = case[0]
    service.assigned.side_effect = [True]*when + [False]
    with pytest.raises(PermissionError):
        preview(*case)
    assert service.timeline.call_count == when


def test_stale_snapshot(case):
    service = case[0]
    detail = service.detail.return_value
    service.detail.side_effect = [detail, dict(detail, revision=3)]
    with pytest.raises(Stale):
        preview(*case)


def test_expired_evidence_clears_preview(case):
    service = case[0]
    detail = service.detail.return_value
    service.detail.side_effect = [detail, dict(detail, alerts=[dict(rule="AUTH-1", unavailable=1)])]
    result = preview(*case)
    assert result["review"] == "escalate"
    assert not result["references"] and not result["counts"]


def test_incomplete_alerts_skip_logs(case):
    case[0].detail.return_value["alerts_truncated"] = True
    result = preview(*case)
    case[0].timeline.assert_not_called()
    assert result["review"] == "escalate" and result["gaps"] == ("alert_limit",)


def test_timeline_limit(case):
    service = case[0]
    row = dict(service.timeline.return_value[0], timestamp="2026-01-01T00:00:00Z")
    service.timeline.side_effect = [[row]*100, [row]]
    result = preview(*case)
    assert result["gaps"] == ("timeline_limit",) and "counts" not in result


def test_duplicate_reference_denied(case):
    case[0].timeline.return_value *= 2
    with pytest.raises(ValueError, match="Duplicate evidence"):
        preview(*case)


def test_wrong_tenant(case):
    case[0].context.tenant = uuid4()
    with pytest.raises(PermissionError):
        preview(*case)
    case[0].assigned.assert_not_called()


@pytest.fixture
def knowledge():
    from app.rag.search import Citation
    from hashlib import sha256
    quote = "Investigate failed logon attempts."
    citation = Citation(chunk_id=uuid4(), document_id=uuid4(), source="sigma",
                        source_url="https://example.invalid/test", version="1",
                        content_hash="c"*64, chunk_hash=sha256(quote.encode()).hexdigest(),
                        start=0, end=len(quote), quote=quote)
    engine = Mock()
    engine.search.return_value.evidence = (citation,)
    return engine


def test_parallel_retrieval_never_receives_event_fields(case, knowledge):
    from threading import Barrier
    barrier = Barrier(2, timeout=5)
    service = case[0]
    def read(*args, **kwargs):
        barrier.wait()
        return service.timeline.return_value
    def search(*args, **kwargs):
        barrier.wait()
        return knowledge.search.return_value
    service.timeline.side_effect = read
    knowledge.search.side_effect = search
    result = preview(*case, engine=knowledge)
    assert knowledge.search.call_args.args == (case[1], "failed logon attempts")
    assert knowledge.search.call_args.kwargs["source"] == "sigma"
    citation, = knowledge.search.return_value.evidence
    knowledge.validate.assert_called_once_with(case[1], (citation,))
    assert result["report"]["citations"][0]["chunk_hash"] == citation.chunk_hash
    assert citation.quote not in str(result)
    assert set(result["metrics"]) == {"supervisor", "logs", "intelligence", "correlate",
                                      "risk", "verify", "recommend", "render"}


def test_invalidated_citation_denies_report(case, knowledge):
    knowledge.validate.side_effect = PermissionError()
    with pytest.raises(PermissionError):
        preview(*case, engine=knowledge)


def test_no_fallback_on_permission_failure(case, knowledge):
    knowledge.search.side_effect = PermissionError()
    with pytest.raises(PermissionError):
        preview(*case, engine=knowledge)
    assert knowledge.search.call_count == 1


def test_timeout_bounded(case, knowledge):
    knowledge.search.side_effect = TimeoutError()
    result = preview(*case, engine=knowledge)
    assert knowledge.search.call_count == 2
    assert result["review"] == "escalate" and not result["report"]["citations"]
    assert result["report"]["limitations"] == ("retrieval_unavailable",)


def test_wrong_source_abstains(case, knowledge):
    citation, = knowledge.search.return_value.evidence
    knowledge.search.return_value.evidence = (citation.model_copy(update={"source": "incident"}),)
    result = preview(*case, engine=knowledge)
    assert result["review"] == "escalate" and result["rounds"] == 2
    assert not result["report"]["recommended_actions"]


def test_approved_reset_requires_review(case, knowledge):
    case[0].detail.return_value["alerts"][0]["gaps"] = ["password_reset"]
    result = preview(*case, engine=knowledge)
    assert result["review"] == "escalate" and not result["report"]["citations"]
    assert "possible_authorized_reset" in result["gaps"]

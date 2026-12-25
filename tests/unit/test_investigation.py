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

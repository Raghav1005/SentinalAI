from threading import Event
from unittest.mock import Mock
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.events.api import Decision, EventEndpoints, StartRun
from app.events.service import Stale
from app.runs import Runs, fingerprint


def test_report_digest_handles_database_json_roundtrip():
    assert fingerprint({"revision": 1, "rules": ("AUTH-1",)}) == fingerprint(
        {"rules": ["AUTH-1"], "revision": 1})
    assert fingerprint({"revision": 2}) != fingerprint({"revision": 1})


def test_cross_service_registration_refused():
    with pytest.raises(ValueError):
        EventEndpoints(Mock(), {}, runs=Mock())


@pytest.mark.parametrize("body", [
    {"reason": "triage", "tenant": str(uuid4())},
    {"reason": "run a tool"},
    {"reason": "triage", "actor": str(uuid4())},
])
def test_run_only_accepts_server_scoped_reasons(body):
    with pytest.raises(ValidationError):
        StartRun.model_validate(body)


@pytest.mark.parametrize("body", [
    {"decision": "execute"},
    {"decision": "approve", "report": {}},
    {"decision": "note", "note": " "},
    {"decision": "publish"},
])
def test_review_does_not_accept_actions_or_client_reports(body):
    with pytest.raises(ValidationError):
        Decision.model_validate(body)


def test_worker_drains_and_stops():
    stop = Event()
    jobs = Runs(Mock())
    jobs.expire = Mock(return_value=0)
    lease = object()
    jobs.claim = Mock(return_value=lease)
    jobs.execute = Mock(side_effect=lambda item: stop.set())
    jobs.serve(stop)
    jobs.execute.assert_called_once_with(lease)
    jobs.claim.assert_called_once()
    jobs.expire.assert_called_once()


def test_worker_sanitizes_failure_and_backs_off(caplog):
    stop = Mock()
    stop.is_set.side_effect = [False, True]
    jobs = Runs(Mock())
    jobs.expire = Mock(return_value=0)
    jobs.claim = Mock(side_effect=RuntimeError("sensitive database detail"))
    jobs.serve(stop)
    assert "sensitive" not in caplog.text
    stop.wait.assert_called_once_with(2)


def test_fence_refuses_missing_lease():
    conn = Mock()
    conn.execute.return_value.fetchone.return_value = None
    with pytest.raises(Stale):
        Runs._fence(conn, Mock())

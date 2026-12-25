from types import SimpleNamespace

import pytest

from app.evaluation import investigations as evaluation
from app.guidance import linked, supported


def test_development_suite():
    report = evaluation.evaluate()
    assert report["failures"] == []
    assert report["cases"] == 60 and report["graph_trials"] == 50
    assert len(report["groups"]) == 6 and set(report["groups"].values()) == {10}
    assert report["outcomes"] == {"pending_review": 30, "escalate": 10, "denied": 10, "no_alert": 10}
    assert report["searches"] == 65
    latency = report["latency_ms"]
    assert 0 <= latency["p50"] <= latency["p95"] <= latency["p99"]


def test_failure_does_not_log_raw_data(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("sensitive fixture detail")

    monkeypatch.setattr(evaluation, "preview", broken)
    report = evaluation.evaluate()
    assert len(report["failures"]) == 50
    assert "sensitive fixture detail" not in str(report)


def test_false_attribution_fails_evaluation(monkeypatch):
    preview = evaluation.preview

    def fabricated(*args, **kwargs):
        result = preview(*args, **kwargs)
        result["report"]["mitre_techniques"] = ({"identifier": "T9999"},)
        return result

    monkeypatch.setattr(evaluation, "preview", fabricated)
    with pytest.raises(AssertionError, match="attribution"):
        evaluation.trial("access", "direct")


@pytest.mark.parametrize("text", [
    "ATT&CK: T9999 extra", "ATT&CK: T9999/001", "ATT&CK: T9999.1",
    "ATT&CK: T9999\nATT&CK: T9998", "ATT&CK: T9999?query",
])
def test_only_unambiguous_exact_reference_lines(text):
    assert linked((SimpleNamespace(source="policy", quote=text),)) is None


def test_non_guidance_source_cannot_propose_a_technique():
    assert linked((SimpleNamespace(source="incident", quote="ATT&CK: T9999"),)) is None


def test_auth_success_requires_both_event_types():
    assert not supported(("AUTH-2",), {"failure": 5})
    assert not supported(("AUTH-2",), {"success": 1})
    assert supported(("AUTH-1", "AUTH-2"), {"failure": 5, "success": 1})


def test_protected_change_or_privilege_event():
    assert supported(("CHANGE-1",), {"control": 1})
    assert supported(("CHANGE-1",), {"privilege": 1})
    assert not supported(("CHANGE-1",), {"signal": 1})

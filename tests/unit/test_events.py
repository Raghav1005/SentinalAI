from dataclasses import replace
from datetime import timedelta
import json
from uuid import uuid4

import pytest

from app.evaluation.events import START, TENANT, evaluate, event, scenarios
from app.events.detect import Context, Rules, SHADOW, detect, severity
from app.events.normalize import Input, LIMIT, Source, normalize, parse
from app.policy import Grant


def source(adapter="linux"):
    return Source(Grant(TENANT, uuid4(), "I", 1, True), uuid4(), adapter, uuid4())


def clean(_):
    return True


def sample(**fields):
    return dict(timestamp="2026-01-01T05:30:00+05:30", event_type="failed_password") | fields


@pytest.mark.parametrize("adapter,raw,expected", [
    ("linux", "failed_password", "failure"), ("windows", "4624", "success"),
    ("firewall", "deny", "denial"), ("application", "role_granted", "privilege"),
    ("cloud", "UpdateTrail", "control"), ("siem", "alert", "signal")])
def test_source_normalization(adapter, raw, expected):
    item, = parse(json.dumps([sample(event_type=raw)]).encode(), "application/json", clean)
    result = normalize(item, source(adapter), START, b"x"*32)
    assert result.timestamp == START and result.event_type == expected


def test_no_raw_values_and_stable_pseudonyms():
    src = source()
    raw = sample(username="User@Example.invalid", hostname="Example.Host.", source_ip="::ffff:192.0.2.6",
                 message="secret=synthetic-only", event_id="sensitive-reference",
                 metadata={"reset_confirmed": True})
    a = normalize(Input(**raw), src, START, b"x"*32)
    b = normalize(Input(**(raw | dict(hostname="example.host", username="user@example.invalid"))),
                  src, START+timedelta(minutes=1), b"x"*32)
    assert a.fingerprint == b.fingerprint and a.event_id != b.event_id
    assert a.source_ip == "192.0.2.6" and not a.metadata.reset_confirmed
    for value in ("user@example.invalid", "example.host", "synthetic-only", "sensitive-reference"):
        assert value not in a.model_dump_json().lower()
    foreign = replace(src, grant=replace(src.grant, tenant=uuid4()))
    assert normalize(Input(**raw), foreign, START, b"x"*32).username != a.username


@pytest.mark.parametrize("patch", [dict(timestamp="2026-01-01T00:00:00"), dict(source="other"),
    dict(tenant_id="other"), dict(metadata={"approved": True}), dict(event_type="unknown"),
    dict(username=" \n"), dict(hostname="../file"), dict(source_ip="invalid"),
    dict(source_ip="fe80::1%zone"), dict(destination_ip="999.8.7.6"),
    dict(timestamp="2026-01-01T00:02:01Z"), dict(timestamp="2025-01-01T00:00:00Z"),
    dict(message="x"*4097), dict(event_id=17)])
def test_bad_event(patch):
    with pytest.raises((ValueError, PermissionError)):
        normalize(Input(**sample(**patch)), source(), START, b"x"*32)


@pytest.mark.parametrize("raw,media", [
    (b"[]", "application/json"), (b"{}", "application/json"),
    (b'[{"event_type":"x","event_type":"y"}]', "application/json"),
    (json.dumps([sample()]*101).encode(), "application/json"),
    (b"x"*(LIMIT+1), "application/json"), (b"\xff", "text/csv"),
    (b"timestamp,event_type,event_type\n1,2,3", "text/csv"),
    (b"timestamp,event_type\n1,2,3", "text/csv"), (b"test", "text/plain")],
    ids=["empty", "mapping", "duplicate", "count", "oversized", "encoding", "columns", "width", "media"])
def test_bad_batch(raw, media):
    with pytest.raises(ValueError):
        parse(raw, media, clean)


@pytest.mark.parametrize("result", [None, False, 1, "clean"])
def test_scan_fails_closed(result):
    with pytest.raises(PermissionError):
        parse(json.dumps([sample()]).encode(), "application/json", lambda _: result)


def test_csv_and_json_deduplicate():
    csv = b"timestamp,event_type\r\n2026-01-01T00:00:00Z,failed_password\r\n"
    a, = parse(csv, "text/csv", clean)
    b, = parse(json.dumps([sample()]).encode(), "application/json", clean)
    src = source()
    assert normalize(a, src, START, b"x"*32).fingerprint == normalize(b, src, START, b"x"*32).fingerprint


@pytest.mark.parametrize("name,stream,expected", list(scenarios()))
def test_rule_boundaries_and_order(name, stream, expected):
    context = Context(TENANT, changes={("ticket", "host", "control"): (START, START+timedelta(hours=1))})
    result, _ = detect(stream, context)
    assert {m.rule for m in result} == expected
    assert detect(stream[::-1], context)[0] == result


def test_shadow_baselines():
    context = Context(TENANT)
    stream = [event(i, "success", hostname=f"host{i}") for i in range(5)]
    results, missing = detect(stream, context)
    assert not results and missing["ACCOUNT-1.missing_history"] == 5
    baseline = {("account", START.date()): (frozenset(),)*14}
    assert detect(stream, replace(context, accounts=baseline))[0][0].rule == "ACCOUNT-1"
    stream = [event(i, "signal", 0) for i in range(51)]
    rates = {("host", "signal", START.date(), 0, 0): (5,)*28}
    assert detect(stream, replace(context, rates=rates))[0][0].rule == "RATE-1"
    assert not detect(stream[:50], replace(context, rates=rates))[0]
    rates[next(iter(rates))] = (1, 100)*14
    assert not detect(stream, replace(context, rates=rates))[0]
    stream = [event(i, "denial", i, destination_ip=f"192.0.2.{i+1}") for i in range(10)]
    assert [m.rule for m in detect(stream, context)[0]] == ["ACCESS-2"]
    assert SHADOW == {"ACCESS-2", "ACCOUNT-1", "RATE-1"}


def test_registry_unknown_and_missing_keys():
    results, gaps = detect([event(1, "control"), event(2, username=None)], Context(TENANT))
    assert not results and gaps["CHANGE-1.approval_unknown"] == gaps["AUTH-1.missing_key"] == 1
    with pytest.raises(PermissionError):
        detect([event(1, tenant_id=uuid4())], Context(TENANT))


def test_risk_and_thresholds():
    context = Context(TENANT, Rules(version="tuned", failures=3), tiers={"host": "critical"})
    stream = [event(0), event(1), event(2, sensor=uuid4())]
    match, = detect(stream, context)[0]
    assert match.risk == 65 and match.confidence == "high"
    stream.append(event(3, "success", metadata={"reset_confirmed": True}))
    auth = detect(stream, context)[0][-1]
    assert severity(auth.risk) == "critical" and auth.confidence == "low"
    assert "password_reset" in auth.gaps
    with pytest.raises(ValueError):
        Rules(failures=0)


def test_accuracy():
    report = evaluate()
    assert report["tp"] == 10 and report["tn"] == 70 and not report["errors"]

def test_source_bound_exports():
    line = "2026-01-01T00:00:00Z demo sshd[123]: Failed password for test from 192.0.2.6 port 22 ssh2"
    data = json.dumps([{"line": line}]).encode()
    result, = parse(data, "application/json", clean, "linux")
    assert result.event_type == "failed_password" and result.username == "test"
    windows = json.dumps([dict(EventID=4625, EventRecordID=111,
                               TimeCreated="2026-01-01T00:00:00Z", Computer="demo",
                               TargetUserName="test", IpAddress="192.0.2.6")]).encode()
    exported, = parse(windows, "application/json", clean, "windows")
    assert exported.event_id == "111" and exported.event_type == "4625"
    for raw, adapter in ((data, "windows"), (windows, "linux"),
                         (data.replace(b"ssh2", b"ssh2 extra"), "linux")):
        with pytest.raises(ValueError):
            parse(raw, "application/json", clean, adapter)

"""Synthetic labeled event sequences. Shadow matches are assessed separately."""
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.events.detect import Context, SHADOW, detect
from app.events.normalize import Event

VERSION = "synthetic-events-v1"
START = datetime(2026, 1, 1, tzinfo=UTC)
TENANT = UUID(int=1)


def event(n: int, kind="failure", seconds=None, **values):
    t = START + timedelta(seconds=n*60 if seconds is None else seconds)
    return Event.model_validate(dict(event_id=UUID(int=100+n), tenant_id=TENANT, source_id=UUID(int=3),
        sensor=UUID(int=4), timestamp=t, received_at=t, source="synthetic", event_type=kind,
        upstream_id=None, fingerprint=f"{n:064x}", source_ip="192.0.2.1", destination_ip="192.0.2.2",
        hostname="host", username="account", metadata={}, severity="info", message=None, trusted=True) | values)


def scenarios():
    auth = [event(n) for n in range(5)]
    deny = [event(n, "denial", n*10) for n in range(6)]
    yield "auth", auth, {"AUTH-1"}
    yield "auth_short", auth[:4], set()
    yield "auth_duplicate", auth[:4] + auth[:1], set()
    yield "auth_edge", auth[:4] + [event(4, seconds=300)], set()
    yield "auth_other_host", auth[:4] + [event(4, hostname="other")], set()
    yield "auth_other_user", auth[:4] + [event(4, username="other")], set()
    yield "auth_other_ip", auth[:4] + [event(4, source_ip="192.0.2.9")], set()
    yield "auth_a", auth + [event(6, "success")], {"AUTH-1", "AUTH-2"}
    yield "auth_equal", auth + [event(6, "success", 240)], {"AUTH-1"}
    yield "auth_last", auth + [event(14, "success")], {"AUTH-1", "AUTH-2"}
    yield "auth_expired", auth + [event(15, "success", 841)], {"AUTH-1"}
    yield "access", deny, {"ACCESS-1"}
    yield "access_short", deny[:5], set()
    yield "access_edge", deny[:5] + [event(5, "denial", 120)], set()
    yield "access_other_ip", deny[:5] + [event(5, "denial", 50, destination_ip="192.0.2.5")], set()
    yield "privilege", [event(1, "privilege")], {"CHANGE-1"}
    yield "control", [event(1, "control")], {"CHANGE-1"}
    yield "untrusted", [event(1, "control", trusted=False)], set()
    yield "approved", [event(1, "control", metadata={"change_id": "ticket"})], set()
    yield "signal", [event(1, "signal")], set()


def evaluate():
    counts = dict(tp=0, tn=0, fp=0, fn=0)
    errors = []
    context = Context(TENANT, changes={("ticket", "host", "control"): (START, START+timedelta(hours=1))})
    for name, stream, expected in scenarios():
        found = {m.rule for m in detect(stream, context)[0]} - SHADOW
        if found != expected:
            errors.append(name)
        for rule in ("AUTH-1", "AUTH-2", "ACCESS-1", "CHANGE-1"):
            counts[("t" if (rule in expected) == (rule in found) else "f")
                   + ("p" if rule in found else "n")] += 1
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    return dict(dataset=VERSION, **counts, errors=errors, precision=tp/(tp+fp) if tp+fp else None,
                recall=tp/(tp+fn), f1=2*tp/(2*tp+fp+fn))


if __name__ == "__main__":
    report = evaluate()
    print(report)
    raise SystemExit(int(bool(report["errors"])))

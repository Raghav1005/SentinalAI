"""Tenant-local event-time rules. Shadow decisions never create incidents."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import groupby
from statistics import fmean, pstdev
from uuid import UUID

from app.events.normalize import Event

MINUTE = timedelta(minutes=1)
RISK = {"AUTH-1": 35, "AUTH-2": 60, "ACCESS-1": 35, "CHANGE-1": 55,
        "ACCOUNT-1": 40, "ACCESS-2": 45, "RATE-1": 30}
SHADOW = {"ACCOUNT-1", "ACCESS-2", "RATE-1"}


@dataclass(frozen=True)
class Rules:
    version: str = "events-v1"
    failures: int = 5
    denials: int = 6
    assets: int = 10
    hosts: int = 5
    rate: int = 50
    deviations: int = 4

    def __post_init__(self):
        if not self.version or any(type(n) is not int or not 1 <= n <= 10000 for n in
                                   (self.failures, self.denials, self.assets, self.hosts,
                                    self.rate, self.deviations)):
            raise ValueError("Invalid rules")


@dataclass(frozen=True)
class Context:
    tenant: UUID
    rules: Rules = Rules()
    tiers: dict[str, str] = field(default_factory=dict)
    # Trusted, tenant-scoped registry keyed by change digest, host and event kind.
    changes: dict[tuple, tuple[datetime, datetime]] | None = None
    # Only supply complete historical days preceding the trigger date.
    accounts: dict[tuple, tuple[frozenset, ...]] = field(default_factory=dict)
    rates: dict[tuple, tuple[int, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class Match:
    rule: str
    key: tuple
    trigger: Event
    evidence: tuple[Event, ...]
    risk: int
    confidence: str
    gaps: tuple[str, ...]


def severity(score):
    return "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 30 else "low"


def detect(events: list[Event], context: Context):
    if any(e.tenant_id != context.tenant for e in events):
        raise PermissionError("Mixed tenants")
    ordered = sorted({e.event_id: e for e in events}.values(), key=lambda e: (e.timestamp, e.event_id))
    windows = defaultdict(deque)
    thresholds = defaultdict(deque)
    results, coverage = [], Counter()
    rules = context.rules

    def emit(rule, key, trigger, evidence):
        evidence = tuple(evidence)
        gaps = []
        tier = context.tiers.get(trigger.hostname)
        if tier not in {"ordinary", "important", "critical"}:
            gaps.append("unknown_tier")
        if any(e.metadata.reset_confirmed for e in evidence):
            gaps.append("password_reset")
        independent = any(
            e.trusted and trigger.trusted and e.sensor != trigger.sensor
            and e.timestamp >= trigger.timestamp - 5*MINUTE
            and (e.event_type, e.username, e.hostname, e.source_ip, e.destination_ip)
            == (trigger.event_type, trigger.username, trigger.hostname,
                trigger.source_ip, trigger.destination_ip)
            for e in evidence)
        risk = RISK[rule] + {"critical": 20, "important": 10}.get(tier, 0) + 10*independent
        confidence = "low" if gaps else "high" if independent else "medium"
        results.append(Match(rule, key, trigger, evidence, min(100, risk), confidence, tuple(gaps)))

    for t, stream in groupby(ordered, key=lambda e: e.timestamp):
        group = list(stream)
        pending = {}

        def collect(rule, key, duration, e):
            if not all(key):
                coverage[rule + ".missing_key"] += 1
                return
            window = windows[rule, key]
            while window and window[0].timestamp <= t - duration*MINUTE:
                window.popleft()
            window.append(e)
            pending[rule, key] = (e, window)

        for e in group:
            auth = (e.username, e.source_ip, e.hostname)
            collect("RATE-1", (e.hostname, e.event_type), 5, e)
            if e.event_type == "failure":
                collect("AUTH-1", auth, 5, e)
            elif e.event_type == "success":
                if not all(auth):
                    coverage["AUTH-2.missing_key"] += 1
                else:
                    prior = thresholds[auth]
                    while prior and prior[0][0] < t - 10*MINUTE:
                        prior.popleft()
                    if prior:
                        emit("AUTH-2", auth, e, (*prior[-1][1], e))
                if e.hostname:
                    collect("ACCOUNT-1", (e.username,), 10, e)
                else:
                    coverage["ACCOUNT-1.missing_key"] += 1
            elif e.event_type == "denial":
                collect("ACCESS-1", (e.username, e.destination_ip), 2, e)
                if e.destination_ip:
                    collect("ACCESS-2", (e.source_ip,), 5, e)
                else:
                    coverage["ACCESS-2.missing_key"] += 1
            elif e.event_type in {"privilege", "control"}:
                if not e.trusted or not e.hostname:
                    coverage["CHANGE-1.missing_key"] += 1
                elif context.changes is None:
                    coverage["CHANGE-1.approval_unknown"] += 1
                else:
                    approval = context.changes.get((e.metadata.change_id, e.hostname, e.event_type))
                    if not e.metadata.change_id or not approval or not approval[0] <= t < approval[1]:
                        emit("CHANGE-1", (e.hostname, e.event_type), e, (e,))

        for (rule, key), (trigger, window) in pending.items():
            if rule == "AUTH-1":
                if len(window) < rules.failures:
                    continue
                thresholds[key].append((t, tuple(window)))
            elif rule == "ACCESS-1":
                if len(window) < rules.denials:
                    continue
            elif rule == "ACCESS-2":
                if len({e.destination_ip for e in window}) < rules.assets:
                    continue
            elif rule == "ACCOUNT-1":
                history = context.accounts.get((*key, t.date()), ())
                if len(history) != 14:
                    coverage["ACCOUNT-1.missing_history"] += 1
                    continue
                unseen = {e.hostname for e in window}.difference(*history)
                if len(unseen) < rules.hosts:
                    continue
            elif rule == "RATE-1":
                history = context.rates.get((*key, t.date(), t.hour, t.minute), ())
                if len(history) != 28 or any(type(x) is not int or x < 0 for x in history):
                    coverage["RATE-1.missing_history"] += 1
                    continue
                if len(window) <= max(rules.rate, fmean(history) + rules.deviations*pstdev(history)):
                    continue
            emit(rule, key, trigger, window)
    return results, dict(coverage)

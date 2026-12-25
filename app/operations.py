"""Content-free measurements and tenant-local investigation health signals."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass
class ModelUsage:
    calls: int = 0
    unconfirmed: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    micro_usd: int = 0


_current = ContextVar("investigation_usage", default=None)


@contextmanager
def measure_usage():
    usage = ModelUsage()
    token = _current.set(usage)
    try:
        yield usage
    finally:
        _current.reset(token)


def dispatched():
    usage = _current.get()
    if usage is not None:
        usage.calls += 1
        usage.unconfirmed += 1


def reported(inputs, outputs, micro_usd):
    usage = _current.get()
    if usage is not None:
        usage.unconfirmed -= 1
        usage.input_tokens += inputs
        usage.output_tokens += outputs
        usage.micro_usd += micro_usd


def persist(conn, lease, samples):
    for name, (outcome, duration, usage) in samples.items():
        conn.execute("""INSERT INTO sentinel.node_measurement
            (tenant_id,run_id,attempt,node,outcome,elapsed_us,calls,unconfirmed,
             input_tokens,output_tokens,micro_usd)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (lease.analyst.tenant, lease.run, lease.attempt, name, outcome, duration,
             usage.calls, usage.unconfirmed, usage.input_tokens, usage.output_tokens, usage.micro_usd))


def alerts(stats):
    jobs, billing = stats["jobs"], stats["gateway"]
    checks = {
        "queue_full": jobs["queued"] >= 50,
        "queue_delayed": jobs["oldest_wait_s"] >= 120,
        "worker_overdue": jobs["overdue"] > 0,
        "delivery_failed": jobs["failed"] > 0,
        "budget_frozen": billing["frozen"] is True,
        "budget_overrun": billing["overruns"] > 0,
        "usage_unconfirmed": billing["unknown"] > 0 or any(
            row["unconfirmed"] for row in stats["nodes"].values()),
    }
    return [code for code, triggered in checks.items() if triggered]


def overview(events, actor, minutes):
    if type(minutes) is not int or not 1 <= minutes <= 1440:
        raise ValueError("Invalid window")
    with events.transaction(actor, {"A"}) as conn:
        stats, = conn.execute("SELECT sentinel.operations(%s)", (minutes,)).fetchone()
        return dict(stats, alerts=alerts(stats), percentiles=["p50", "p95", "p99"])

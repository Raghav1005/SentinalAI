"""Offline graph accounting drill with real PostgreSQL and a simulated provider."""
import asyncio
from datetime import UTC, datetime
from functools import partial
import json
from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory
from time import sleep
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

from app.events.normalize import Source
from app.llm_gateway.gateway import Pricing, Response
from app.llm_gateway.routing import Resource, Route, SummaryGateway
from app.operations import overview
from app.policy import Grant
from app.progress import Progress
from scripts.identity_fixture import provision
from scripts.verify_identity import database, execute, image, require
from scripts.verify_ingestion import denied
from scripts.verify_restore import jobs, prepare


class FixtureProvider:
    mode = "success"
    calls = 0

    def upper_bound(self, text):
        return 128

    async def generate(self, text, max_output):
        self.calls += 1
        if self.mode == "timeout":
            raise TimeoutError("Synthetic timeout after dispatch")
        body = "{}" if self.mode == "invalid" else '{"summary":"No evidence","uncertainty":"insufficient"}'
        return Response(body, 100, 32)


def exercise(factory, actors):
    admin, analyst, viewer, importer, worker = actors
    runs = jobs(factory, worker, token_bytes(32))
    events, engine = runs.events, runs.reviews.engine
    source = Source(importer, uuid4(), "windows", uuid4(), True)
    event = dict(event_id="win1", timestamp=datetime.now(UTC).isoformat(),
                 event_type="4719", hostname="synthetic-host")
    events.ingest(source, uuid4(), json.dumps([event]).encode())
    case, = events.incidents(admin)
    incident = UUID(case["incident_id"])
    revision = events.update(admin, incident, case["revision"], uuid4(),
                             analyst=analyst.actor, viewer=viewer.actor)["revision"]

    provider = FixtureProvider()
    routes = {analyst.tenant: Route(provider, Pricing(100, 100))}

    def search(actor, text, **filters):
        def read(conn, current, key):
            if current != analyst or key != incident or not events.assigned(current, key):
                raise PermissionError()
            return Resource(current.tenant, current.actor, key, text)

        gateway = SummaryGateway(routes=routes, pipeline=engine.pipeline,
                                 open_connection=factory, read_authorized=read)
        asyncio.run(gateway.run(actor, incident))
        return SimpleNamespace(evidence=())

    engine.search = search

    def start():
        job = UUID(runs.start(analyst, incident, revision, uuid4(), "triage")["run_id"])
        lease = runs.claim()
        require(lease.run == job and lease.attempt == 1, "Unexpected delivery")
        return lease

    def verify(charged, unknown, failed, reused):
        stats = overview(events, admin, 60)
        node, ledger = stats["nodes"]["intelligence"], stats["gateway"]
        require(provider.calls == node["calls"] == charged + unknown, "Dispatch count mismatch")
        require(node["unconfirmed"] == ledger["unknown"] == unknown and ledger["reserved"] == 0,
                "Unconfirmed charge mismatch")
        require(node["input_tokens"] == charged * 100 and node["output_tokens"] == charged * 32
                and ledger["charged_tokens"] == charged * 132
                and node["micro_usd"] == ledger["charged_micro_usd"] == charged, "Usage mismatch")
        require(node["failed"] == failed and node["reused"] == reused and node["latency_ms"][0] > 0,
                "Node outcomes missing")
        require(all(not other["calls"] for name, other in stats["nodes"].items()
                    if name != "intelligence"), "Usage attributed to another node")
        require(("usage_unconfirmed" in stats["alerts"]) == bool(unknown), "Usage signal mismatch")

    enter = Progress.enter

    def interrupt(progress, node):
        if node == "correlate":
            raise ConnectionError("Interrupt after both searches")
        return enter(progress, node)

    first = start()
    with patch.object(Progress, "enter", interrupt):
        denied(ConnectionError, runs.execute, first)
    verify(2, 0, 0, 0)
    sleep(2.1)
    retry = runs.claim()
    require(retry.run == first.run and retry.attempt == 2, "Missing retry")
    runs.execute(retry)
    require(runs.status(analyst, retry.run)["status"] == "ready", "Recovery failed")
    verify(2, 0, 0, 1)
    print("PASS two charges, recovered intelligence checkpoint and no repeat dispatch")

    for mode, charged, unknown, failed in (("invalid", 3, 0, 1), ("timeout", 3, 1, 2)):
        provider.mode = mode
        lease = start()
        denied(PermissionError, runs.execute, lease)
        require(runs.status(analyst, lease.run)["status"] == "failed", "Gateway denial retried")
        verify(charged, unknown, failed, 1)
    print("PASS malformed response charged, timeout unconfirmed and administrator alerted")


def main():
    tenant = uuid4()
    actors = [Grant(tenant, uuid4(), role, 1, True) for role in "ASVIW"]
    with TemporaryDirectory(prefix="sentinel-node-usage-") as folder:
        root = Path(folder)
        provision(root)
        with database(root, image("postgres", "16-alpine")) as cid:
            connect = prepare(cid, root, actors)
            execute(cid, f"""INSERT INTO sentinel.budget_policy
                (tenant_id,request_tokens,request_micro,daily_actor_micro,monthly_micro,monthly_tokens,actor_rpm)
                VALUES ('{tenant}',4096,100,1000,1000,20000,10)""")
            exercise(partial(connect, dbname="sentinelai"), actors)
    print("PASS disposable accounting drill cleanup. Provider and guardrail models simulated.")


if __name__ == "__main__":
    main()

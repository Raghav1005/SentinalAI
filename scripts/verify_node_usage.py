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

import httpx

from app.events.normalize import Source
from app.llm_gateway.gateway import Pricing
from app.llm_gateway.ollama import OllamaProvider
from app.llm_gateway.routing import Resource, Route, SummaryGateway
from app.operations import overview
from app.policy import Grant
from app.progress import Progress
from scripts.identity_fixture import provision
from scripts.verify_identity import database, execute, image, require
from scripts.verify_ingestion import denied
from scripts.verify_restore import jobs, prepare


class FixtureServer:
    mode = "success"
    calls = 0
    model = "fixture:local"
    digest = "a" * 64

    def client(self):
        return httpx.AsyncClient(base_url="http://127.0.0.1:11434", trust_env=False,
                                 transport=httpx.MockTransport(self.handle))

    def handle(self, request):
        if request.url.path == "/api/tags":
            pin = "b" * 64 if self.mode == "changed" else self.digest
            return httpx.Response(200, json={"models": [{"name": self.model, "digest": pin}]})
        if request.url.path == "/api/show":
            return httpx.Response(200, json={"capabilities": ["completion"], "model_info": {
                "general.architecture": "fixture", "fixture.context_length": 4096}})
        require(request.url.path == "/api/generate", "Unexpected local provider operation")
        self.calls += 1
        if self.mode == "timeout":
            raise httpx.ReadTimeout("Synthetic timeout after dispatch")
        body = "{}" if self.mode == "invalid" else '{"summary":"No evidence","uncertainty":"insufficient"}'
        result = dict(model=self.model, done=True, done_reason="stop",
                      prompt_eval_count=100, eval_count=32, response=body)
        if self.mode == "missing":
            del result["eval_count"]
        elif self.mode == "overrun":
            # Exceed the output limit alone, well below the total reservation.
            result.update(prompt_eval_count=375, eval_count=257)
        return httpx.Response(200, json=result)


def exercise(factory, actors):
    server = FixtureServer()
    with patch.object(OllamaProvider, "_client", server.client):
        check_usage(factory, actors, server)


def check_usage(factory, actors, server):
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

    provider = OllamaProvider(server.model, server.digest)
    routes = {analyst.tenant: Route(provider, Pricing(1000, 10000))}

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

    def verify(charged, unknown, failed, reused, overruns=0):
        stats = overview(events, admin, 60)
        node, ledger = stats["nodes"]["intelligence"], stats["gateway"]
        require(server.calls == node["calls"] == charged + unknown + overruns, "Dispatch count mismatch")
        require(node["unconfirmed"] == ledger["unknown"] == unknown and ledger["reserved"] == 0,
                "Unconfirmed charge mismatch")
        # Independent expected totals, including per-call rounding and denied usage.
        inputs = charged * 100 + overruns * 375
        outputs = charged * 32 + overruns * 257
        require(node["input_tokens"] == inputs and node["output_tokens"] == outputs
                and ledger["charged_tokens"] == inputs + outputs
                and node["micro_usd"] == ledger["charged_micro_usd"] == charged + 3 * overruns,
                "Usage mismatch")
        require(ledger["overruns"] == overruns and ledger["frozen"] is bool(overruns)
                and ("budget_overrun" in stats["alerts"]) == bool(overruns)
                and ("budget_frozen" in stats["alerts"]) == bool(overruns), "Budget signal mismatch")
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

    for failed, (mode, charged, unknown, overruns) in enumerate((
        ("changed", 2, 0, 0),
        ("invalid", 3, 0, 0),
        ("timeout", 3, 1, 0),
        ("missing", 3, 2, 0),
        ("overrun", 3, 2, 1),
        ("success", 3, 2, 1),  # A healthy provider must remain unreachable after the freeze.
    ), start=1):
        server.mode = mode
        lease = start()
        denied(PermissionError, runs.execute, lease)
        require(runs.status(analyst, lease.run)["status"] == "failed", "Gateway denial retried")
        verify(charged, unknown, failed, 1, overruns)
    print("PASS pin mismatch released, malformed response charged, timeout and missing counts unconfirmed")
    print("PASS output overrun charged, administrator alerted and subsequent dispatch blocked")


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

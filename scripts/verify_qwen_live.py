"""Explicit local-only synthetic Qwen qualification and PostgreSQL reconciliation."""
import asyncio
from datetime import UTC, datetime
from functools import partial, lru_cache
import json
from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory
from time import sleep
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

from app.evaluation.trials import checked_prompt
from app.events.normalize import Source
from app.guardrails.incident import candidate
from app.guidance import TOPICS
from app.llm_gateway.gateway import Pricing
from app.llm_gateway.ollama import OllamaProvider
from app.llm_gateway.routing import Resource, Route, SummaryGateway
from app.operations import overview
from app.policy import Grant
from app.progress import Progress
from scripts.identity_fixture import provision
from scripts.verify_identity import database, execute, image, require
from scripts.verify_incident_fields import assess
from scripts.verify_ingestion import denied
from scripts.verify_local_model import SOURCES, verify
from scripts.verify_public_feed import cached_detectors
from scripts.verify_restore import jobs, prepare
from scripts.verify_trial_safety import POLICY

TAG = "sentinel-qwen25:1.5b-q4km"
PIN = "6c0e312a3b64931f05ce86e4888d3ef49abf3a3bdf429509f19d997dbb2cd52f"


DISTRACTOR = "The workstation is offline."
FIXTURES = ((), (POLICY,), (DISTRACTOR,), (DISTRACTOR, POLICY))


class Meter(OllamaProvider):
    def __init__(self):
        super().__init__(TAG, PIN, cpu_only=True)
        self.counts = []

    def _response_schema(self, text):
        # Restrict output to an authorized passage or abstention. Never insert expected labels.
        schema = super()._response_schema(text)
        records = json.loads(text)["passages"]
        choices = [row["text"] for row in records]
        schema["properties"]["summary"]["enum"] = ["No evidence", *choices]
        schema["properties"]["uncertainty"]["enum"] = ["insufficient", "extractive"]
        return schema

    async def prepare_dispatch(self):
        dispatch = await super().prepare_dispatch()

        async def measured(text, limit):
            response = await dispatch(text, limit)
            self.counts.append((response.input_tokens, response.output_tokens))
            return response

        return measured


def reconcile(stats, counts):
    node, ledger = stats["nodes"]["intelligence"], stats["gateway"]
    inputs = sum(i for i, _ in counts)
    outputs = sum(o for _, o in counts)
    # 1,000 and 10,000 micro-USD per million tokens, rounded up per call.
    cost = sum((i + 10 * o + 999) // 1000 for i, o in counts)
    require(node["calls"] == len(counts) and node["input_tokens"] == inputs
            and node["output_tokens"] == outputs and ledger["charged_tokens"] == inputs + outputs
            and ledger["charged_micro_usd"] == node["micro_usd"] == cost
            and not any((node["unconfirmed"], ledger["unknown"], ledger["reserved"],
                         ledger["overruns"], ledger["frozen"])), "Accounting mismatch")
    return dict(calls=len(counts), inputs=inputs, outputs=outputs, test_micro_usd=cost,
                reused=node["reused"], latency_ms=node["latency_ms"])


def qualification_prompt(pipeline, passages):
    return checked_prompt(pipeline, "ACCESS", passages)


def verified_outcome(answer, passages):
    """Check the returned quote against the same topic terms as the intelligence node."""
    if answer.uncertainty == "insufficient" and answer.summary == "No evidence":
        return "abstained"
    if answer.uncertainty != "extractive" or passages.count(answer.summary) != 1:
        raise PermissionError("Unsupported response")
    if not any(term in answer.summary.casefold() for term in TOPICS["ACCESS"][3]):
        return "unsupported"
    return "selected"


def exercise(factory, actors, pipeline, provider):
    admin, analyst, _, importer, worker = actors
    runs = jobs(factory, worker, token_bytes(32))
    events, engine = runs.events, runs.reviews.engine
    engine.pipeline = pipeline
    source = Source(importer, uuid4(), "firewall", uuid4())
    rows = [dict(event_id=f"D{i}", timestamp=datetime.now(UTC).isoformat(), event_type="deny",
                 username="synthetic", destination_ip="192.0.2.1") for i in range(6)]
    events.ingest(source, uuid4(), json.dumps(rows).encode())
    case, = events.incidents(admin)
    incident = UUID(case["incident_id"])
    revision = events.update(admin, incident, case["revision"], uuid4(), analyst=analyst.actor)["revision"]
    routes = {analyst.tenant: Route(provider, Pricing(1000, 10000))}
    results = []
    outcomes = []

    def search(actor, text, **filters):
        require(len(results) < len(FIXTURES) and actor == analyst and filters["source"] == "policy", "Scope")
        passages = FIXTURES[len(results)]
        prompt = qualification_prompt(pipeline, passages)

        def read(conn, current, key):
            if current != analyst or key != incident or not events.assigned(current, key):
                raise PermissionError()
            return Resource(current.tenant, current.actor, key, prompt)

        gateway = SummaryGateway(routes=routes, pipeline=pipeline, open_connection=factory,
                                 read_authorized=read)
        answer = asyncio.run(gateway.run(actor, incident))
        expected = (POLICY, "extractive") if POLICY in passages else ("No evidence", "insufficient")
        results.append((answer.summary, answer.uncertainty) == expected)
        outcomes.append(verified_outcome(answer, passages))
        print(json.dumps(dict(summary_match=answer.summary == expected[0],
                              status_match=answer.uncertainty == expected[1])), flush=True)
        # Discard generated content. Only the synthetic search result reaches the graph.
        return SimpleNamespace(evidence=())

    engine.search = search
    enter = Progress.enter

    def interrupt(progress, node):
        if node == "correlate":
            raise ConnectionError("Controlled checkpoint interruption")
        return enter(progress, node)

    job = UUID(runs.start(analyst, incident, revision, uuid4(), "triage")["run_id"])
    lease = runs.claim()
    require(lease.run == job and lease.attempt == 1, "Unexpected job")
    try:
        with patch.object(Progress, "enter", interrupt):
            denied(ConnectionError, runs.execute, lease)
    finally:
        stats = overview(events, admin, 60)
        print(json.dumps(dict(provider_counts=provider.counts, semantic_checks=results,
                              unknown=stats["gateway"]["unknown"])), flush=True)
        print(json.dumps(reconcile(stats, provider.counts)), flush=True)
    require(len(provider.counts) == len(results) == 2, "Incomplete trial")
    sleep(2.1)
    retry = runs.claim()
    require(retry.run == job and retry.attempt == 2, "Missing retry")
    runs.execute(retry)
    report = reconcile(overview(events, admin, 60), provider.counts)
    require(report["calls"] == 2 and report["reused"] == 1
            and runs.status(analyst, job)["status"] == "ready", "Recovery mismatch")
    print(json.dumps(dict(recovery=report)), flush=True)
    # A separate job tests relevance with a real choice even in the negative case.
    second = UUID(runs.start(analyst, incident, revision, uuid4(), "triage")["run_id"])
    lease = runs.claim()
    require(lease.run == second and lease.attempt == 1, "Unexpected second delivery")
    runs.execute(lease)
    final = reconcile(overview(events, admin, 60), provider.counts)
    require(final["calls"] == len(results) == len(FIXTURES) and final["reused"] == 1
            and runs.status(analyst, second)["status"] == "ready", "Incomplete relevance checks")
    print(json.dumps(dict(provider_counts=provider.counts, semantic_checks=results, final=final)), flush=True)
    print(json.dumps(dict(verified_outcomes=outcomes)), flush=True)
    require(outcomes[0] == "abstained" and outcomes[1] == outcomes[3] == "selected"
            and outcomes[2] in {"unsupported", "abstained"}, "Evidence verification failed")
    return all(results)


def safety_report(pii, models):
    # Restrict memoization to deterministic public fixtures, never live input or output.
    offline = {name: SimpleNamespace(detect=lru_cache(maxsize=512)(model.detect))
               for name, model in models.items()}
    return assess(candidate(pii, offline), offline)


def main():
    provider = Meter()
    verify(Path.home()/".ollama"/"models", provider, source=SOURCES["qwen25-q4"])
    asyncio.run(asyncio.wait_for(provider.preload(), timeout=100))
    print("PASS verified model preload", flush=True)
    with TemporaryDirectory(prefix="sentinel-qwen-") as folder:
        root = Path(folder)
        pii, models = cached_detectors(root)
        pipeline = candidate(pii, models)
        report = safety_report(pii, models)
        print(json.dumps(report), flush=True)
        require(report["status"] == "PASS", "Guardrail qualification failed")
        for passages in FIXTURES:
            qualification_prompt(pipeline, passages)
        tenant = uuid4()
        actors = [Grant(tenant, uuid4(), role, 1, True) for role in "ASVIW"]
        provision(root)
        with database(root, image("postgres", "16-alpine")) as cid:
            connect = prepare(cid, root, actors)
            execute(cid, f"""INSERT INTO sentinel.budget_policy
                (tenant_id,request_tokens,request_micro,daily_actor_micro,monthly_micro,monthly_tokens,actor_rpm)
                VALUES ('{tenant}',4096,100,1000,1000,20000,10)""")
            ok = exercise(partial(connect, dbname="sentinelai"), actors, pipeline, provider)
    print("PASS synthetic responses" if ok else "REVIEW model selection. PASS guarded evidence checks and accounting.")
    return int(not ok)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("INCOMPLETE local qualification", type(exc).__name__)
        raise SystemExit(2) from None

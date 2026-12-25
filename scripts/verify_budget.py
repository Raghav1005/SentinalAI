"""Owner-run concurrency test on an isolated, disposable PostgreSQL container."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import UUID, uuid4

from app.controls import Usage
from app.database import connect
from app.guardrails.pipeline import Pipeline
from app.llm_gateway.budget import DatabaseBudget
from app.llm_gateway.gateway import Pricing, Response
from app.llm_gateway.routing import Resource, Route, SummaryGateway
from app.policy import Grant
from scripts.identity_fixture import provision
from scripts.verify_identity import database, execute, image, require, seed
from scripts.verify_postgres import ROOT


async def check_routing(cid, factory, analyst, outsider):
    """Real TLS, grants, ledger and audit. Synthetic reader, classifiers and provider."""
    execute(cid, f"UPDATE sentinel.budget_policy SET request_tokens=300 "
                 f"WHERE tenant_id='{analyst.tenant}';")
    item = Resource(analyst.tenant, analyst.actor, uuid4(), "user@example.invalid")

    class FixtureProvider:
        calls = 0

        def upper_bound(self, text):
            return 20

        async def generate(self, text, max_output):
            require(text == "[REDACTED]", "Unmasked provider request")
            self.calls += 1
            if self.calls == 2:
                await asyncio.to_thread(execute, cid,
                    f"UPDATE sentinel.memberships SET role='V' WHERE tenant_id='{analyst.tenant}' "
                    f"AND actor_id='{analyst.actor}';")
            return Response('{"summary":"safe","uncertainty":"limited"}', 8, 3)

    def clean(text):
        return False

    provider = FixtureProvider()
    gateway = SummaryGateway(
        routes={analyst.tenant: Route(provider, Pricing(10000, 10000))},
        pipeline=Pipeline(anonymize=str, secrets=clean, injection=clean,
                          jailbreak=clean, toxicity=clean),
        open_connection=factory, read_authorized=lambda conn, grant, key: item)
    answer = await gateway.run(analyst, item.resource_id)
    require(answer.summary == "safe", "Missing permitted summary")
    for grant, key in ((outsider, item.resource_id), (analyst, uuid4()),
                       (analyst, item.resource_id), (analyst, item.resource_id)):
        try:
            await gateway.run(grant, key)
        except PermissionError:
            continue
        raise RuntimeError("Expected routing denial")
    require(provider.calls == 2, "Unexpected dispatch count")
    require(execute(cid, "SELECT count(*) FROM sentinel.budget_ledger "
                         f"WHERE tenant_id='{analyst.tenant}' AND state='charged' "
                         "AND tokens=11 AND micro=1;") == "2", "Missing charges")
    require(execute(cid, "SELECT count(*) FILTER (WHERE allowed), count(*) FILTER (WHERE NOT allowed) "
                         "FROM sentinel.audit WHERE action='gateway';") == "1|4",
            "Unexpected gateway audit totals")
    print("PASS tenant routing, masking, mid-call role change, charges and audits (mock provider)")


def check(cid, root, port, grants):
    execute(cid,(ROOT/"migrations/004_gateway_budget.sql").read_text(encoding="utf-8"))
    execute(cid, """
        UPDATE sentinel.memberships SET role='S' WHERE role='V';
        INSERT INTO sentinel.budget_policy
          (tenant_id,request_tokens,request_micro,daily_actor_micro,monthly_micro,monthly_tokens,actor_rpm)
          SELECT tenant_id, 100, 20, 40, 50, 500, 100 FROM sentinel.memberships;
    """)
    config = SimpleNamespace(db_host="127.0.0.1",
                             db_password=(root/"db_password").read_text(encoding="ascii"))
    factory = partial(connect,config,root/"db"/"tls.crt",port)
    first, other = [Grant(UUID(tenant),UUID(actor),"S",version,True)
                    for (_,tenant,actor,_),version in zip(grants,(1,2),strict=True)]
    colleague = Grant(first.tenant,uuid4(),"S",1,True)
    execute(cid,f"INSERT INTO sentinel.memberships (tenant_id,actor_id,role) "
                f"VALUES ('{colleague.tenant}','{colleague.actor}','S');")

    def attempt(_):
        try:
            return DatabaseBudget(first,factory).reserve(Usage(10,10))
        except PermissionError:
            return None

    with ThreadPoolExecutor(max_workers=8) as workers:
        tickets = list(filter(None, workers.map(attempt,range(12))))
    require(len(tickets)==4,"Concurrent daily cap failed")
    print("PASS 4 of 12 concurrent requests admitted at daily cap")

    def denied(fn,*args):
        try:
            fn(*args)
        except PermissionError:
            return
        raise RuntimeError("Expected budget denial")

    a = DatabaseBudget(first,factory)
    b = DatabaseBudget(other,factory)
    peer = DatabaseBudget(colleague,factory)
    denied(b.settle,tickets[0],Usage(1,1))
    denied(peer.settle,tickets[0],Usage(1,1))
    denied(peer.reserve,Usage(10,11))
    second = b.reserve(Usage(10,10))
    b.settle(second,Usage(6,6))
    a.settle(tickets[0],Usage(6,6))
    denied(a.settle,tickets[0],Usage(1,1))
    a.abandon(tickets[1],dispatched=False)
    a.abandon(tickets[2],dispatched=True)
    denied(a.reserve,Usage(10,15))
    peer.settle(peer.reserve(Usage(10,20)),Usage(9,20))
    denied(a.reserve,Usage(10,5))
    print("PASS tenant isolation, monthly cap, settlement, release and uncertain usage")
    denied(a.settle,tickets[3],Usage(11,11))
    denied(a.reserve,Usage(1,1))
    require(execute(cid,"SELECT count(*) FROM sentinel.budget_policy WHERE frozen;")=="1",
            "Missing durable overrun freeze")
    require(execute(cid,"SELECT count(*) FROM sentinel.budget_ledger WHERE state='unknown';")=="1",
            "Unknown usage was lost")
    print("PASS durable overrun freeze and retained unknown charges")
    asyncio.run(check_routing(cid, factory, other, first))


def main():
    ref = image("postgres","16-alpine")
    with TemporaryDirectory(prefix="sentinel-budget-") as folder:
        root = Path(folder)
        _, grants = provision(root)
        with database(root,ref) as cid:
            port = seed(cid,root,grants)
            check(cid,root,port,grants)
    print("PASS PostgreSQL gateway budgets and cleanup")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        import subprocess
        if isinstance(error,subprocess.CalledProcessError):
            # Only migration/test errors are useful. Never print raw SQL or credentials.
            print("Database setup failed. Docker stage:",error.cmd[1])
        print("Budget check failed:",type(error).__name__,getattr(error,"sqlstate",None))
        raise SystemExit(1) from None

from dataclasses import replace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, MagicMock, Mock, patch
from uuid import uuid4

from psycopg.pq import TransactionStatus

from app.guardrails.pipeline import Pipeline
from app.llm_gateway.gateway import Pricing, Response
from app.llm_gateway.routing import Resource, Route, SummaryGateway
from app.policy import Grant
from scripts.verify_budget import check_routing


class RoutingTests(IsolatedAsyncioTestCase):
    def setUp(self):
        self.grant = Grant(uuid4(), uuid4(), "S", 1, True)
        self.item = Resource(self.grant.tenant, self.grant.actor, uuid4(), "a@example.invalid")
        self.reader = Mock(return_value=self.item)
        self.provider = Mock()
        self.provider.upper_bound.return_value = 20
        self.provider.generate = AsyncMock(return_value=Response(
            '{"summary":"safe","uncertainty":"limited"}', 8, 3))
        self.factory = MagicMock()
        self.conn = self.factory.return_value.__enter__.return_value
        self.conn.info.transaction_status = TransactionStatus.IDLE
        self.conn.execute.side_effect = self.execute
        self.transitions = []
        self.events = []
        self.membership = ("S", 1)
        self.routes = {self.grant.tenant: Route(self.provider, Pricing(1000000, 2000000))}
        def clean(text):
            return False
        self.gateway = SummaryGateway(
            routes=self.routes, open_connection=self.factory, read_authorized=self.reader,
            pipeline=Pipeline(anonymize=str, secrets=clean, injection=clean,
                              jailbreak=clean, toxicity=clean))

    def execute(self, sql, params=None):
        result = Mock()
        if "SELECT role" in sql:
            result.fetchone.return_value = self.membership
        elif "budget_change" in sql:
            self.transitions.append(params[0])
            result.fetchone.return_value = (True,)
        elif "INSERT INTO sentinel.audit" in sql:
            self.events.append(params)
        return result

    async def test_server_route_masks_and_rechecks(self):
        self.routes.clear()
        answer = await self.gateway.run(self.grant, self.item.resource_id)
        self.assertEqual(answer.summary, "safe")
        self.provider.generate.assert_awaited_once_with("[REDACTED]", 256)
        self.assertEqual(self.reader.call_count, 3)
        self.assertEqual(self.transitions, ["reserve", "settle"])
        self.assertEqual([e[3:] for e in self.events], [("quota", True), ("gateway", True)])
        self.assertEqual(self.events[0][2], self.events[1][2])

    async def test_wrong_scope_or_missing_assignment(self):
        for item in (None, replace(self.item, tenant=uuid4()), replace(self.item, actor=uuid4()),
                     replace(self.item, resource_id=uuid4())):
            self.reader.return_value = item
            with self.assertRaises(PermissionError):
                await self.gateway.run(self.grant, self.item.resource_id)
            self.assertEqual(self.events[-1][3:], ("gateway", False))
        self.assertFalse(self.transitions)
        self.provider.generate.assert_not_called()

    async def test_no_route_or_stale_grant(self):
        for grant in (replace(self.grant, tenant=uuid4()), replace(self.grant, version=2),
                      replace(self.grant, role="V")):
            with self.assertRaises(PermissionError):
                await self.gateway.run(grant, self.item.resource_id)
        self.reader.assert_not_called()
        self.provider.generate.assert_not_called()

    async def test_access_lost_before_dispatch(self):
        self.reader.side_effect = [self.item, None]
        with self.assertRaises(PermissionError):
            await self.gateway.run(self.grant, self.item.resource_id)
        self.assertEqual(self.transitions, ["reserve", "release"])
        self.provider.generate.assert_not_called()

    async def test_revoked_during_generation_keeps_charge_and_denies_output(self):
        self.reader.side_effect = [self.item, self.item, None]
        with self.assertRaises(PermissionError):
            await self.gateway.run(self.grant, self.item.resource_id)
        self.assertEqual(self.transitions, ["reserve", "settle"])
        self.assertEqual(self.events[-1][3:], ("gateway", False))

    async def test_disposable_runner_control_flow_with_simulated_database(self):
        def admin(cid, sql):
            if "UPDATE sentinel.memberships" in sql:
                self.membership = ("V", 2)
            elif "FROM sentinel.budget_ledger" in sql:
                return str(self.transitions.count("settle"))
            elif "FROM sentinel.audit" in sql:
                decisions = [e[-1] for e in self.events if e[3] == "gateway"]
                return f"{decisions.count(True)}|{decisions.count(False)}"

        outsider = replace(self.grant, tenant=uuid4(), actor=uuid4())
        with patch("scripts.verify_budget.execute", side_effect=admin), patch("builtins.print"):
            await check_routing("fixture", self.factory, self.grant, outsider)
        self.assertEqual(self.transitions, ["reserve", "settle"] * 2)

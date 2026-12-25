from dataclasses import replace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import Mock, MagicMock, AsyncMock
from uuid import uuid4

from app.controls import Usage
from app.llm_gateway.budget import DatabaseBudget
from app.llm_gateway.gateway import Pricing, Response, summarize
from app.policy import Grant


class DatabaseBudgetTests(IsolatedAsyncioTestCase):
    def setUp(self):
        self.grant = Grant(uuid4(),uuid4(),"S",1,True)
        self.factory = MagicMock()
        self.db = self.factory.return_value.__enter__.return_value
        self.db.execute.return_value.fetchone.return_value = (True,)
        self.budget = DatabaseBudget(self.grant,self.factory)
        self.provider = Mock()
        self.provider.upper_bound.return_value = 30
        self.provider.generate = AsyncMock(return_value=Response(
            '{"summary":"safe","uncertainty":"incomplete"}',10,8))
        self.events = []

    async def call(self):
        return await summarize("test",grant=self.grant,open_connection=self.factory,
            pipeline=Mock(inspect=lambda text:text),provider=self.provider,
            pricing=Pricing(1000000,2000000),audit=self.events.append)

    def transitions(self):
        return [c.args[1] for c in self.db.execute.call_args_list
                if "budget_change" in c.args[0]]

    async def test_reconcile_same_ticket(self):
        self.assertEqual((await self.call()).summary,"safe")
        reserve,settle = self.transitions()
        self.assertEqual(reserve,("reserve",settle[1],286,542,1))
        self.assertEqual(settle,("settle",reserve[1],18,26,1))
        self.assertEqual(self.events,["reserved","allowed"])

    async def test_denied_before_provider(self):
        self.db.execute.return_value.fetchone.return_value = (False,)
        with self.assertRaises(PermissionError):
            await self.call()
        self.provider.generate.assert_not_called()

    async def test_outage_no_fallback(self):
        self.factory.side_effect = ConnectionError("sensitive")
        with self.assertRaisesRegex(PermissionError,"^Gateway denied$"):
            await self.call()
        self.provider.generate.assert_not_called()

    async def test_unknown_charge(self):
        self.provider.generate.side_effect = TimeoutError()
        with self.assertRaises(PermissionError):
            await self.call()
        self.assertEqual([row[0] for row in self.transitions()],["reserve","unknown"])

    def test_role_denied_before_db(self):
        for grant in (replace(self.grant,role="V"),replace(self.grant,active=False)):
            with self.assertRaises(PermissionError):
                DatabaseBudget(grant,self.factory).reserve(Usage(1,1))
        self.factory.assert_not_called()

    def test_overrun_commits_before_error(self):
        self.db.execute.return_value.fetchone.return_value = (False,)
        with self.assertRaises(PermissionError):
            self.budget.settle(uuid4(),Usage(21,32),over_limit=True)
        self.db.transaction.return_value.__exit__.assert_called_once_with(None,None,None)
        self.assertEqual(self.transitions()[0][0],"overrun")

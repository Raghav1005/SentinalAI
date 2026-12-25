from unittest import TestCase
from unittest.mock import Mock
from concurrent.futures import ThreadPoolExecutor
from app.controls import BrowserQuota, Limits, Usage, audit
from app.policy import Grant
from uuid import uuid4


class ControlsTests(TestCase):
    def test_multi_scope_windows(self):
        now = [0]
        quota = BrowserQuota(lambda:now[0])
        tenant = uuid4()
        for _ in range(5):
            actor = Grant(tenant,uuid4(),"S",1,True)
            for _ in range(60):
                self.assertEqual(quota.interactive(actor),0)
            self.assertEqual(quota.interactive(actor),60)
        sixth = Grant(tenant,uuid4(),"S",1,True)
        self.assertEqual(quota.interactive(sixth),60)
        self.assertEqual(quota.interactive(Grant(uuid4(),sixth.actor,"V",1,True)),0)
        now[0] = 60
        self.assertEqual(quota.interactive(sixth),0)

    def test_concurrent(self):
        limits = Limits(10, Usage(8, 6))
        def attempt(_):
            try:
                limits.reserve(Usage(1,1))
                return 1
            except PermissionError:
                return 0
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(50))), 6)

    def test_recovery(self):
        limits = Limits(1, Usage(10,10), iter([0,59,60]).__next__)
        t = limits.reserve(Usage(10,10))
        limits.settle(t,Usage(2,1))
        with self.assertRaises(PermissionError):
            limits.reserve(Usage(1,1))
        ticket = limits.reserve(Usage(8,9))
        with self.assertRaises(PermissionError):
            limits.settle(ticket,Usage(9,9))
        self.assertTrue(limits.frozen)

    def test_audit_failure_propagates(self):
        db = Mock()
        db.execute.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            audit(db, Mock(), "req", "quota", False)

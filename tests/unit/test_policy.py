from unittest import TestCase
from dataclasses import replace
from uuid import uuid4
from app.policy import Grant, authorize


class PolicyTests(TestCase):
    def test_role_matrix(self):
        for role, action in zip("ASVIW", ("read_audit","investigate","read_redacted","ingest","run_lease")):
            g = Grant(uuid4(), uuid4(), role, 1, True)
            authorize(g,g,g.tenant,action,related=True,internal=True)
            for other in set("ASVIW")-{role}:
                bad = replace(g, role=other)
                with self.assertRaises(PermissionError):
                    authorize(bad,bad,g.tenant,action,related=True,internal=True)
            with self.assertRaises(PermissionError):
                authorize(g,g,uuid4(),action,related=True,internal=True)

    def test_revoke_and_relation(self):
        g = Grant(uuid4(), uuid4(), "S", 1, True)
        for stale in (replace(g,active=False),replace(g,version=2),replace(g,actor=uuid4())):
            with self.assertRaises(PermissionError):
                authorize(stale,g,g.tenant,"investigate",related=True)
        with self.assertRaises(PermissionError):
            authorize(g,g,g.tenant,"investigate")
        worker = replace(g,role="W")
        with self.assertRaises(PermissionError):
            authorize(worker,worker,g.tenant,"run_lease",related=True)

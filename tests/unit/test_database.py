from unittest import TestCase
from unittest.mock import MagicMock
from uuid import uuid4
from pathlib import Path
from app.database import scoped, TransactionStatus


class DatabaseTests(TestCase):
    def setUp(self):
        self.conn = MagicMock()
        self.conn.info.transaction_status = TransactionStatus.IDLE
        self.ids = uuid4(), uuid4()

    def test_scoped(self):
        self.conn.execute.return_value.fetchone.return_value = ("V", 2)
        with scoped(self.conn, *self.ids) as grant:
            self.assertEqual(grant, ("V", 2))
        sql, params = self.conn.execute.call_args_list[2].args
        self.assertEqual(sql.count("true"), 2)
        self.assertEqual(params, tuple(map(str, self.ids)))
        self.conn.transaction.return_value.__exit__.assert_called_once()

    def test_denials(self):
        self.conn.execute.return_value.fetchone.return_value = None
        with self.assertRaises(PermissionError), scoped(self.conn, *self.ids):
            self.fail()
        self.conn.info.transaction_status = TransactionStatus.INTRANS
        with self.assertRaises(RuntimeError), scoped(self.conn, *self.ids):
            self.fail()

    def test_sql_contract(self):
        sql = (Path(__file__).resolve().parents[2]/"migrations/001_foundation.sql").read_text()
        for table in ("audit", "memberships"):
            for mode in ("ENABLE", "FORCE"):
                self.assertIn(f"ALTER TABLE sentinel.{table} {mode} ROW LEVEL SECURITY", sql)
        self.assertIn("WITH CHECK", sql)
        self.assertNotIn("GRANT UPDATE", sql)

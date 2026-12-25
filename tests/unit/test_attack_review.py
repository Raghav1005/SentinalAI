from contextlib import nullcontext
from dataclasses import replace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from app.ingestion.attack import Quarantined
from app.ingestion.review import decide, inspect_pending, submit
from app.policy import Grant
from tests.unit.test_attack_import import item, bundle, options


@pytest.fixture
def db():
    conn = MagicMock()
    with patch("app.ingestion.review.scoped", return_value=nullcontext(("I", 1))) as scope:
        yield lambda: nullcontext(conn), conn, scope


def test_write_masked_only(db, item):
    factory, conn, _ = db
    raw = bundle(item)
    args = options(raw)
    submit(factory, args["session"], args["snapshot"], raw, args["scan"], args["pipeline"])
    insert, audit = conn.execute.call_args_list
    assert "attack_import" in insert.args[0]
    payload = insert.args[1][-1].obj
    assert "example.org" not in str(payload)
    assert payload["records"][0]["description"] == "Contact [REDACTED]"
    assert "sentinel.audit" in audit.args[0] and audit.args[1][-1] is True


def test_quarantine_digest_only(db, item):
    factory, conn, _ = db
    raw = bundle(item)
    args = options(raw)
    with pytest.raises(Quarantined):
        submit(factory, args["session"], args["snapshot"], raw, lambda _: None, args["pipeline"])
    insert, audit = conn.execute.call_args_list
    assert "attack_quarantine" in insert.args[0]
    assert insert.args[1] == (args["session"].tenant, args["session"].actor, args["snapshot"].digest)
    assert audit.args[1][-1] is False


def test_stale_at_write(db, item):
    factory, conn, scope = db
    scope.side_effect = [nullcontext(("I", i)) for i in (1, 1, 2)]
    raw = bundle(item)
    args = options(raw)
    with pytest.raises(PermissionError):
        submit(factory, args["session"], args["snapshot"], raw, args["scan"], args["pipeline"])
    conn.execute.assert_not_called()


def test_decision(db):
    factory, conn, scope = db
    user = Grant(uuid4(), uuid4(), "I", 1, True)
    with pytest.raises(PermissionError):
        inspect_pending(factory, user, "a"*40)
    admin = replace(user, role="A")
    scope.return_value = nullcontext(("A", 1))
    with pytest.raises(ValueError):
        decide(factory, admin, "a"*40, "b"*64, 1)
    conn.execute.return_value.rowcount = 0
    with pytest.raises(PermissionError):
        decide(factory, admin, "a"*40, "b"*64, True)
    conn.execute.return_value.rowcount = 1
    decide(factory, admin, "a"*40, "b"*64, False)
    assert conn.execute.call_args_list[-2].args[1][1] is False

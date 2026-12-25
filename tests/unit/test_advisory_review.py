from contextlib import nullcontext
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from app.ingestion import advisory_review as queue
from app.ingestion.advisories import NVD, KEV
from app.policy import Grant
from tests.unit.test_advisories import feeds, run


@pytest.fixture
def db():
    conn = MagicMock()
    with patch("app.ingestion.advisory_review._transaction", return_value=nullcontext(conn)):
        yield conn, Grant(uuid4(), uuid4(), "A", 1, True)


def test_page_metadata(feeds):
    feeds[NVD]["startIndex"] = 1
    batch = run(NVD, feeds[NVD])
    data = queue._payload(batch)
    assert batch.page == 1 and data["total"] == 2
    assert "example.org" not in str(data)
    assert data["entries"]["CVE-2020-0000"]["allowed_roles"] == []
    assert queue._payload(run(KEV, feeds[KEV]))["catalog_version"] == "2020.01.02"


def test_tombstone(feeds):
    feeds[NVD]["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    assert queue._payload(run(NVD, feeds[NVD]))["entries"] == {
        "CVE-2020-0000": {"withdrawn": True, "updated_at": "2020-01-02T00:00:00+00:00"}}


@pytest.mark.parametrize("entries", [[], [None], [{"withdrawn": True}],
                                     [{"withdrawn": False}, {"withdrawn": True}],
                                     [{"withdrawn": False}, None]])
def test_hidden(db, entries):
    conn, admin = db
    conn.execute.return_value.fetchall.return_value = [(x,) for x in entries]
    assert queue.current(None, admin, KEV, "CVE-2020-0000") is None


def test_review_denials(db):
    conn, admin = db
    conn.execute.return_value.rowcount = 0
    with pytest.raises(ValueError):
        queue.decide(None, admin, NVD, "a"*64, 1)
    with pytest.raises(PermissionError):
        queue.decide(None, admin, NVD, "a"*64, True)
    with pytest.raises(ValueError):
        queue.current(None, admin, KEV, "not-an-id")

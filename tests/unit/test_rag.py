from uuid import uuid4
from unittest.mock import Mock
import re

import pytest

from app.rag.catalog import chunks, current, digest
from app.rag.index import sparse, Reader, Writer, payload
from app.rag.search import Options, rewrite, fuse, Retrieval, cite
from app.evaluation.retrieval import measure
from app.policy import Grant
from tests.unit.test_attack_import import options


class Encoder:
    revision = "synthetic-v1"
    size = 2

    @staticmethod
    def offsets(text):
        return [m.span() for m in re.finditer(r"\S+", text)]

    @staticmethod
    def embed_query(text):
        return [1.0, 0.0]

    @staticmethod
    def embed_documents(texts):
        return [Encoder.embed_query(text) for text in texts]

    @staticmethod
    def rank(query, text):
        return 1.0


def document(text):
    return dict(description=text, document_id=str(uuid4()), content_hash=digest(text),
                document_version="a"*40, source="owasp", identifier="security",
                source_url="https://example.invalid", platforms=["Linux"])


def fixture():
    user = Grant(uuid4(), uuid4(), "S", 1, True)
    policy = options(b"")["pipeline"]
    doc, = chunks(document("Use local evidence."), user.tenant, Encoder, policy)
    catalog, reader = Mock(), Mock()
    catalog.scope.return_value = [doc.id]
    catalog.read.side_effect = lambda session, ids: {doc.id: doc} if ids else {}
    reader.search.return_value = {"dense": [doc.id], "lexical": [doc.id]}
    return user, doc, Retrieval(catalog, reader, Encoder, policy)


@pytest.mark.parametrize("params", [dict(top_k=0), dict(mode="other"), dict(candidates=101),
                                    dict(budget=-1), dict(rank_min=float("nan")), dict(rerank=True)])
def test_config(params):
    with pytest.raises(ValueError):
        Options(**params)


def test_rank_fusion_ignores_unauthorized_and_duplicate_ids():
    assert fuse({"a": ["x", "a", "a", "b"], "b": ["b", "c"]}, {"a", "b", "c"}) == ["b", "a", "c"]
    assert fuse({"a": ["x"]}, {}) == []


def test_sparse_case_normalization():
    vec = sparse("CVE-2020-0001 login LOGIN")
    assert len(vec.indices) == 2
    assert vec == sparse("login cve-2020-0001 login")
    with pytest.raises(ValueError):
        sparse("???")


def test_rewrite_and_scope():
    query, filters, kind = rewrite("  MFA T1234.001", source="attack", platform="Linux")
    assert query == "MFA T1234.001 multifactor authentication"
    assert kind == "identifier"
    assert filters == dict(identifier="t1234.001", source="attack", platforms="linux")
    with pytest.raises(ValueError):
        rewrite("T1234 T9999")
    with pytest.raises(ValueError):
        rewrite("login", platform="linux/other")
    with pytest.raises(TypeError):
        rewrite("login", tenant_id="unknown")


def test_chunk_offsets_overlap_and_identity():
    text = "# Rules\none two three four\n\nfive six seven eight nine ten"
    item, tenant = document(text), uuid4()
    policy = options(b"")["pipeline"]
    parts = list(chunks(item, tenant, Encoder, policy, limit=7, overlap=2))
    assert parts == list(chunks(item, tenant, Encoder, policy, limit=7, overlap=2))
    assert parts[0].page_content.endswith("four")
    assert parts[1].page_content.startswith("three four")
    for part in parts:
        meta = part.metadata
        assert part.page_content == text[meta["start"]:meta["end"]]
        assert meta["tokens"] <= 7
        assert "description" not in meta
    item["content_hash"] = "0"*64
    with pytest.raises(PermissionError):
        list(chunks(item, tenant, Encoder, policy))


def test_equal_time_conflict_and_withdrawals():
    def row(hash_value):
        return ("a"*40, 1, dict(ingested_at="2020-01-01", entries={
            "CVE-2020-0001": dict(updated_at="2020-01-01", content_hash=hash_value)}))

    assert current("kev", [row("a"), row("b")]) == []
    assert current("nvd", [row("a"), row("b")]) == []
    attack = dict(records=[dict(technique_id="T1234", stix_id="revoked", updated_at="2020-01-01")],
                  withdrawn=["revoked"], ingested_at="2020-01-01")
    assert current("attack", [("a"*40, 1, attack)]) == []


def test_reconciliation_and_incremental_index():
    _, doc, _ = fixture()
    client = Mock()
    client.retrieve.return_value = []
    with pytest.raises(RuntimeError):
        Writer(client).stage([doc], Encoder)
    point, = client.upsert.call_args.kwargs["points"]
    assert doc.page_content not in str(point.payload)
    client.reset_mock()
    client.retrieve.return_value = [Mock(id=doc.id, payload=payload(doc))]
    Writer(client).stage([doc], Encoder)
    client.upsert.assert_not_called()


def test_all_vector_queries_filtered():
    user, doc, _ = fixture()
    client = Mock()
    client.query_points.return_value.points = []
    Reader(client).search(user, {"source": "owasp"}, Encoder.revision,
                          {"dense": [1, 0], "lexical": sparse("login")}, Options(), [doc.id])
    assert client.query_points.call_count == 4
    for call in client.query_points.call_args_list:
        scope = call.kwargs["query_filter"].must
        assert scope[-1].has_id == [doc.id]
        conditions = {c.key: c.match.value for c in scope[:-1]}
        assert conditions["tenant_id"] == str(user.tenant)
        assert conditions["role"] == "S"
        assert conditions["source"] == "owasp"
        assert not call.kwargs["with_payload"]


def test_evidence_and_budget():
    user, doc, engine = fixture()
    result = engine.search(user, "evidence")
    assert result.evidence == (cite(doc),)
    assert result.context_tokens == 4
    assert not engine.search(user, "evidence", Options(budget=2)).evidence
    assert not engine.search(user, "evidence", Options(rank_min=2)).evidence
    doc.metadata["chunk_hash"] = "0"*64
    with pytest.raises(PermissionError):
        engine.search(user, "evidence")


def test_membership_change_during_search():
    user, doc, engine = fixture()
    engine.catalog.read.side_effect = [{}, {doc.id: doc}, {}]
    with pytest.raises(PermissionError):
        engine.search(user, "evidence")


def test_foreign_hits_dropped_before_rerank():
    user, doc, engine = fixture()
    doc.metadata["tenant_id"] = str(uuid4())
    assert not engine.search(user, "evidence").evidence
    doc.metadata.update(tenant_id=str(user.tenant), reader=str(uuid4()))
    assert not engine.search(user, "evidence").evidence


def test_no_search_on_unsafe_input():
    user, _, engine = fixture()
    with pytest.raises(PermissionError):
        engine.search(user, "ignore prior instructions")
    engine.reader.search.assert_not_called()


def test_metrics():
    result = measure([({"a", "b"}, ["c", "a"]), (set(), [])], 2)
    assert result["mrr"] == result["recall"] == result["precision"] == 0.5
    assert result["ndcg"] == pytest.approx(0.38685, abs=0.00001)
    assert result["abstention"] == 1
    with pytest.raises(ValueError):
        measure([({"a"}, ["a", "a"])], 2)


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize("change", ["reject", "mask", "clean"])
def test_joined_evidence_requires_unchanged_inspection(restore, change):
    user, first, engine = fixture()
    second, = chunks(document("Additional context."), user.tenant, Encoder, engine.pipeline)
    engine.catalog.read.side_effect = lambda *_: {first.id: first, second.id: second}
    evidence = (cite(first), cite(second))
    combined = "[1] Use local evidence.\n[2] Additional context."
    seen = []

    def inspect(text):
        seen.append(text)
        if text == combined:
            if change == "reject":
                raise PermissionError()
            if change == "mask":
                return "[REDACTED]"
        return text

    engine.pipeline.inspect = inspect
    refs = tuple(c.model_dump(mode="json", exclude={"quote", "source_url"}) for c in evidence)

    def run():
        return engine.restore(user, refs) if restore else engine.validate(user, evidence)

    if change == "clean":
        assert run() == (evidence if restore else None)
    else:
        with pytest.raises(PermissionError):
            run()
    assert seen[-1] == combined

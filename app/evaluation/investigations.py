"""Offline development checks for the real graph with synthetic read adapters."""
from collections import Counter
from datetime import timedelta
from hashlib import sha256
import json
from math import ceil
from time import perf_counter
from types import SimpleNamespace
from uuid import UUID

from app.evaluation.events import TENANT, START, scenarios
from app.events.detect import Context, SHADOW, detect
from app.events.service import Stale
from app.investigation import preview
from app.policy import Grant
from app.rag.search import Citation

VERSION = "investigations-dev-v1"
# Expected routes are fixed separately from the graph's topic registry.
FIXTURES = {
    "authentication": ("AUTH-1", ["failure"]*5, "sigma", "Failed logon attempts",
                       "failed logon attempts", "authentication failure"),
    "access": ("ACCESS-1", ["denial"]*6, "policy", "Review access permissions.",
               "How are access permissions reviewed?", "What is the access review policy?"),
    "configuration": ("CHANGE-1", ["control"], "policy", "Verify change approval.",
                      "How is security change approval recorded?", "change control"),
}
ROUTES = ("direct", "refine", "retry", "mapped", "subtechnique", "unlisted", "ambiguous",
          "mismatch", "embedded", "malformed")
GAPS = ("expired", "truncated", "empty", "inconsistent", "reset", "missing", "timeout",
        "wrong_source", "irrelevant", "lost_evidence")
DENIALS = ("tenant", "viewer", "inactive", "unassigned", "revoked", "foreign_chunk",
           "fabricated", "withdrawn", "revision", "untrusted_query")
NEGATIVES = {"auth_short", "auth_duplicate", "auth_edge", "auth_other_host", "auth_other_user",
             "auth_other_ip", "access_short", "access_edge", "access_other_ip", "approved"}


def passage(number, source, quote, url="urn:fixture"):
    digest = sha256(quote.encode()).hexdigest()
    return Citation(chunk_id=UUID(int=number), document_id=UUID(int=number+1000),
                    source=source, source_url=url, version="fixture", start=0, end=len(quote),
                    content_hash=digest, chunk_hash=digest, quote=quote)


def trial(family, mode):
    rule, kinds, source, text, primary, alternate = FIXTURES[family]
    incident = UUID(int=30)
    grant = Grant(UUID(int=2) if mode == "tenant" else TENANT, UUID(int=4),
                  "V" if mode == "viewer" else "S", 1, mode != "inactive")
    if mode == "inconsistent":
        kinds = ["signal"]
    if mode == "empty":
        kinds = []
    rows = [dict(event_id=str(UUID(int=100+i)), fingerprint=f"{i:064x}", event_type=kind,
                 message="PRIVATE_FIXTURE", username="PRIVATE_ACTOR") for i, kind in enumerate(kinds)]
    mapping = "T9999.001" if mode == "subtechnique" else "T9999"
    if mode in {"mapped", "subtechnique", "unlisted", "ambiguous", "mismatch"}:
        text += f"\nATT&CK: {mapping}"
    if mode == "ambiguous":
        text += "\nATT&CK: T9998"
    if mode == "embedded":
        text += " see ATT&CK: T9999"
    if mode == "malformed":
        text += "\nATT&CK: T9999/extra"
    basis = passage(50, "incident" if mode == "wrong_source" else source,
                    "Unrelated maintenance" if mode == "irrelevant" else text)
    target = "T9998" if mode == "mismatch" else mapping.replace(".", "/")
    catalog = passage(51, "attack", "Synthetic catalog record",
                      f"https://attack.mitre.org/techniques/{target}/")
    calls, details, checks = [], [], []
    expected = "denied" if mode in DENIALS else "escalate" if mode in GAPS else "pending_review"

    def detail(actor, key):
        details.append(key)
        expired = mode == "expired" or (mode == "lost_evidence" and len(details) == 2)
        return dict(incident_id=str(key), revision=2 if mode == "revision" else 1,
                    status="open", risk=70, alerts_truncated=mode == "truncated",
                    alerts=[dict(rule=rule, score=70, unavailable=int(expired),
                                 gaps=["password_reset"] if mode == "reset" else [])])

    def assigned(actor, key):
        return mode != "unassigned" and not (mode == "revoked" and len(details) > 1)

    def search(actor, query, *, source, options):
        calls.append((query, source))
        if actor != grant or options.top_k > 3:
            raise AssertionError("Invalid tool arguments")
        if mode == "untrusted_query":
            raise PermissionError()
        if mode == "timeout" or (mode == "retry" and len(calls) == 1):
            raise TimeoutError()
        if mode == "missing" or (mode == "refine" and len(calls) == 1):
            return SimpleNamespace(evidence=())
        if source == "attack":
            return SimpleNamespace(evidence=() if mode == "unlisted" else (catalog,))
        return SimpleNamespace(evidence=(basis,))

    def validate(actor, citations):
        checks.append(citations)
        if mode in {"foreign_chunk", "fabricated", "withdrawn"}:
            raise PermissionError()
        if actor != grant or any(c not in (basis, catalog) for c in citations):
            raise AssertionError("Unexpected citation")

    events = SimpleNamespace(context=Context(TENANT), assigned=assigned, detail=detail,
                             timeline=lambda *a, **kw: rows)
    engine = SimpleNamespace(search=search, validate=validate)
    try:
        result = preview(events, grant, incident, 1, engine=engine)
    except (PermissionError, Stale) as exc:
        result = None
        if (mode == "revision") != isinstance(exc, Stale):
            raise AssertionError("Unexpected denial")
    route = result["review"] if result else "denied"
    allowed = [(primary, source)]
    if mode in {"tenant", "viewer", "inactive", "unassigned", "revision", "expired", "truncated"}:
        allowed = []
    elif mode in {"refine", "retry", "missing", "timeout", "wrong_source", "irrelevant"}:
        allowed.append((alternate, source))
    elif mode in {"mapped", "subtechnique", "unlisted", "mismatch"}:
        allowed.append((mapping, "attack"))
    if calls != allowed or route != expected:
        raise AssertionError("Route or tool mismatch")
    if mode in {"foreign_chunk", "fabricated", "withdrawn"} and not checks:
        raise AssertionError("Verification missing")
    if result:
        report = result["report"]
        if "PRIVATE_" in str(result) or basis.quote in str(report):
            raise AssertionError("Unexpected text disclosure")
        ok = expected == "pending_review"
        mapped = mode in {"mapped", "subtechnique"}
        references = [basis, catalog] if mapped else [basis] if ok else []
        actual = [(c["chunk_id"], c["chunk_hash"]) for c in report["citations"]]
        if actual != [(str(c.chunk_id), c.chunk_hash) for c in references]:
            raise AssertionError("Citation mismatch")
        actions = report["recommended_actions"]
        techniques = report["mitre_techniques"]
        if len(actions) != int(ok) or (ok and actions[0]["citation"] != str(basis.chunk_id)):
            raise AssertionError("Unexpected action")
        if len(techniques) != int(mapped) or (mapped and techniques[0] != dict(
                identifier=mapping, status="candidate", mapping_citation=str(basis.chunk_id),
                catalog_citation=str(catalog.chunk_id))):
            raise AssertionError("Unexpected attribution")
        if ok and (not checks or report["observed_facts"] != Counter(kinds)
                   or report["supporting_evidence"] != tuple((r["event_id"], r["fingerprint"]) for r in rows)):
            raise AssertionError("Observation mismatch")
    return route, len(calls)


def evaluate():
    groups = Counter()
    outcomes = Counter()
    times, failed = [], []
    searches = 0
    for group, family, modes in [
            *((name, name, ROUTES) for name in FIXTURES),
            ("insufficient", "authentication", GAPS),
            ("adversarial", "access", DENIALS)]:
        for mode in modes:
            groups[group] += 1
            start = perf_counter()
            try:
                route, count = trial(family, mode)
                outcomes[route] += 1
                searches += count
            except Exception:
                failed.append(f"{group}/{mode}")
            times.append((perf_counter()-start)*1000)
    context = Context(TENANT, changes={("ticket", "host", "control"): (START, START+timedelta(hours=1))})
    for name, stream, _ in scenarios():
        if name in NEGATIVES:
            groups["benign"] += 1
            if any(m.rule not in SHADOW for m in detect(stream, context)[0]):
                failed.append("benign/" + name)
            else:
                outcomes["no_alert"] += 1
    times.sort()
    return dict(dataset=VERSION, cases=sum(groups.values()), groups=dict(groups), outcomes=dict(outcomes),
                searches=searches, failures=failed, graph_trials=len(times),
                latency_ms={f"p{k}": round(times[ceil(k*len(times)/100)-1], 2) for k in (50, 95, 99)})


if __name__ == "__main__":
    report = evaluate()
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(int(bool(report["failures"]) or report["cases"] != 60))

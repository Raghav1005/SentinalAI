"""Bounded evidence preview and durable analyst decisions. No remediation."""
from collections import Counter
from hashlib import sha256
import json
from time import monotonic
from typing import TypedDict
from functools import wraps
from threading import Lock
from uuid import UUID, uuid4

from langgraph.graph import END, START, StateGraph

from app.events.detect import RISK, SHADOW, severity
from app.events.service import Events, Stale, Conflict, history
from app.operations import measure_usage
from app.policy import Grant, authorize
from app.rag.search import Citation, Retrieval, Options

from app.guidance import TOPICS, candidates, catalog_match, linked, recommendations, supported


class State(TypedDict, total=False):
    run_id: UUID
    incident_id: UUID
    revision: int
    risk: int
    severity: str
    risk_basis: dict
    rules: tuple[str, ...]
    references: tuple[tuple[UUID, str], ...]
    counts: dict[str, int]
    gaps: tuple[str, ...]
    review: str
    context: tuple[Citation, ...]
    saved_citations: tuple[dict, ...]
    limitation: str
    contradictions: tuple[str, ...]
    confidence: str
    rounds: int
    metrics: dict[str, float]
    report: dict
    actions: tuple[dict, ...]


def risk_basis(detail, risk):
    """Compare the retained incident peak with currently verifiable alert peaks."""
    if type(risk) is not int or not 0 <= risk <= 100 or detail["risk"] != risk:
        raise Stale()
    alerts = detail["alerts"]
    if detail["alerts_truncated"] or not alerts or any(a["unavailable"] for a in alerts):
        return dict(status="incomplete", alert_count=None, current_max=None, rule_peaks={})
    peaks = {}
    for alert in alerts:
        rule, score = alert["rule"], alert.get("score")
        if rule not in RISK or rule in SHADOW or type(score) is not int or not 0 <= score <= risk:
            raise Stale()
        peaks[rule] = max(peaks.get(rule, 0), score)
    current = max(peaks.values())
    return dict(status="current" if current == risk else "historical",
                alert_count=len(alerts), current_max=current, rule_peaks=peaks)


def preview(events: Events, analyst: Grant, incident: UUID, revision: int, *, engine: Retrieval | None = None,
            progress=None, samples=None) -> State:
    """Run against a server-resolved grant. Never accept client graph state."""
    if type(revision) is not int or revision < 1 or not isinstance(incident, UUID):
        raise ValueError("Invalid snapshot")
    deadline = monotonic() + 120

    elapsed = {}
    lock = Lock()
    remaining = 6

    def measured(fn):
        @wraps(fn)
        def run(state):
            check()
            start = monotonic()
            outcome = "failed"
            with measure_usage() as usage:
                try:
                    if progress is not None:
                        saved = progress.enter(fn.__name__)
                        if saved is not None:
                            outcome = "reused"
                            return saved
                    output = fn(state)
                    if progress is not None:
                        progress.save(fn.__name__, output)
                    outcome = "completed"
                    return output
                finally:
                    duration = round((monotonic()-start)*1_000_000)
                    with lock:
                        elapsed[fn.__name__] = duration/1000
                        if samples is not None:
                            samples[fn.__name__] = (outcome, duration, usage)
        return run

    def reserve(search=False):
        nonlocal remaining
        check()
        if progress is not None:
            progress.read(search)
        with lock:
            if remaining <= 0:
                raise TimeoutError("Read budget exhausted")
            remaining -= 1

    def check():
        if monotonic() >= deadline:
            raise TimeoutError("Investigation deadline exceeded")

    def snapshot():
        reserve()
        detail = events.detail(analyst, incident)
        if detail["revision"] != revision or detail["incident_id"] != str(incident):
            raise Stale()
        if detail["status"] not in {"open", "investigating"}:
            raise ValueError("Inactive incident")
        return detail

    def supervisor(state: State):
        if analyst.role != "S" or not analyst.active or analyst.tenant != events.context.tenant:
            raise PermissionError("Denied")
        authorize(analyst, analyst, events.context.tenant, "investigate",
                  related=events.assigned(analyst, incident))
        detail = snapshot()
        alerts = detail["alerts"]
        gaps = []
        if not alerts or any(a["unavailable"] for a in alerts):
            gaps.append("missing_evidence")
        if detail["alerts_truncated"]:
            gaps.append("alert_limit")
        caveats = tuple(sorted({g for a in alerts for g in a.get("gaps", ())}))
        confidence = min((a.get("confidence", "low") for a in alerts),
                         key=("low", "medium", "high").index, default="low")
        return dict(contradictions=caveats, confidence=confidence, risk=detail["risk"], rules=tuple(sorted({a["rule"] for a in alerts})),
                    gaps=tuple(gaps))

    def logs(state: State):
        reserve()
        rows = events.timeline(analyst, incident, limit=100)
        if len(rows) == 100:
            # Leave one read for final verification even after refinement.
            return dict(gaps=("timeline_limit",))
        if not rows:
            return dict(gaps=("empty_timeline",))
        refs = tuple((UUID(row["event_id"]), row["fingerprint"]) for row in rows)
        if len({ref[0] for ref in refs}) != len(refs):
            raise ValueError("Duplicate evidence")
        return dict(references=refs, counts=dict(Counter(row["event_type"] for row in rows)))

    def intelligence(state: State):
        if engine is None:
            return dict(context=(), rounds=0, limitation="knowledge_disabled")
        families = {rule.split("-")[0] for rule in state["rules"]}
        if len(families) != 1 or not families <= TOPICS.keys():
            return dict(context=(), rounds=0, limitation="unsupported_topic")
        source, primary, refinement, terms = TOPICS[families.pop()]
        for attempt, query in enumerate((primary, refinement), 1):
            if not events.assigned(analyst, incident):
                raise PermissionError("Assignment revoked")
            reserve(search=True)
            try:
                result = engine.search(analyst, query, source=source,
                                       options=Options(top_k=3))
            except (TimeoutError, ConnectionError):
                if attempt == 2:
                    return dict(context=(), rounds=attempt, limitation="retrieval_unavailable")
                continue
            matches = tuple(c for c in result.evidence if c.source == source and
                            any(term in c.quote.casefold() for term in terms))
            if matches:
                mapping = linked(matches)
                if mapping and attempt == 1:
                    # The catalog lookup consumes the refinement round. Keep at
                    # most three references so recovery can validate all of them.
                    identifier, basis = mapping
                    if not events.assigned(analyst, incident):
                        raise PermissionError("Assignment revoked")
                    reserve(search=True)
                    try:
                        lookup = engine.search(analyst, identifier, source="attack",
                                               options=Options(top_k=1))
                    except (TimeoutError, ConnectionError):
                        lookup = None
                    for item in lookup.evidence if lookup else ():
                        if catalog_match(item, identifier):
                            return dict(context=(basis, item), rounds=2, limitation="")
                    return dict(context=matches, rounds=2, limitation="")
                return dict(context=matches, rounds=attempt, limitation="")
        return dict(context=(), rounds=2, limitation="no_relevant_guidance")

    def correlate(state: State):
        gaps = state["gaps"]
        if engine is not None and state["limitation"]:
            gaps += (state["limitation"],)
        if not gaps and not supported(state["rules"], state.get("counts", {})):
            gaps += ("inconsistent_evidence",)
        if "password_reset" in state["contradictions"]:
            gaps += ("possible_authorized_reset",)
        return dict(gaps=gaps)

    def risk(state: State):
        check()
        return dict(severity=severity(state["risk"]))

    def verify(state: State):
        context = state.get("context", ())
        if state.get("saved_citations") and not state["gaps"]:
            reserve()
            context = engine.restore(analyst, state["saved_citations"])
        elif context and not state["gaps"]:
            reserve()
            engine.validate(analyst, context)
        detail = snapshot()
        if not events.assigned(analyst, incident):
            raise PermissionError("Assignment revoked")
        check()
        basis = risk_basis(detail, state["risk"])
        if basis["status"] == "incomplete":
            gaps = ("alert_limit",) if detail["alerts_truncated"] else ("missing_evidence",)
            return dict(gaps=gaps, references=(), counts={}, context=(), review="escalate", risk_basis=basis)
        if tuple(sorted(basis["rule_peaks"])) != state["rules"]:
            raise Stale()
        return dict(context=() if state["gaps"] else context, risk_basis=basis,
                    review="escalate" if state["gaps"] else "pending_review")

    def recommend(state: State):
        return dict(actions=recommendations(state["rules"], state.get("counts", {}), state["context"]))

    def render(state: State):
        citations = tuple(dict(chunk_id=str(c.chunk_id), document_id=str(c.document_id),
                               version=c.version, chunk_hash=c.chunk_hash,
                               content_hash=c.content_hash, start=c.start, end=c.end)
                          for c in state.get("context", ()))
        report = dict(incident_id=str(incident), revision=revision, observed_facts=state.get("counts", {}),
                      supporting_evidence=tuple((str(i), h) for i, h in state.get("references", ())), rules=state["rules"],
                      risk_score=state["risk"], risk_basis=state["risk_basis"],
                      severity=state["severity"], confidence=state["confidence"],
                      caveats=state["contradictions"], citations=citations, review_status=state["review"],
                      limitations=state["gaps"] or ((state.get("limitation"),) if engine is None else ()),
                      mitre_techniques=candidates(state["context"]),
                      recommended_actions=state["actions"])
        # Quotes are ephemeral. Only verified references leave this invocation.
        return dict(report=report, context=())

    graph = StateGraph(State)
    for fn in (supervisor, logs, intelligence, correlate, risk, verify, recommend, render):
        graph.add_node(fn.__name__, measured(fn))
    graph.add_edge(START, "supervisor")
    graph.add_conditional_edges("supervisor",
                                lambda s: "risk" if s["gaps"] else ["logs", "intelligence"],
                                ["risk", "logs", "intelligence"])
    graph.add_edge(["logs", "intelligence"], "correlate")
    graph.add_edge("correlate", "risk")
    graph.add_edge("risk", "verify")
    graph.add_edge("verify", "recommend")
    graph.add_edge("recommend", "render")
    graph.add_edge("render", END)
    initial = State(run_id=uuid4(), incident_id=incident, revision=revision)
    result = graph.compile().invoke(initial, config={"recursion_limit": 10})
    check()
    result["metrics"] = elapsed
    return result


class Reviews:
    """Persist only a commitment to the draft. Rebuild it before every decision."""
    def __init__(self, events: Events, engine: Retrieval):
        if engine is None:
            raise ValueError("Knowledge engine required")
        self.events = events
        self.engine = engine

    def _draft(self, analyst, incident, revision):
        result = preview(self.events, analyst, incident, revision, engine=self.engine)
        raw = json.dumps(result["report"], sort_keys=True, separators=(",", ":"))
        return result, sha256(raw.encode()).hexdigest()

    def _guard(self, conn, analyst, incident, revision, report):
        current = conn.execute("""SELECT revision FROM sentinel.episode
            WHERE tenant_id=%s AND incident_id=%s AND analyst=%s FOR SHARE""",
            (analyst.tenant, incident, analyst.actor)).fetchone()
        if current != (revision,):
            raise Stale()
        for citation in report["citations"]:
            row = conn.execute("""SELECT body FROM sentinel.knowledge_chunk
                WHERE tenant_id=%s AND chunk_id=%s AND document_id=%s
                  AND metadata->>'document_version'=%s AND metadata->>'content_hash'=%s""",
                (analyst.tenant, UUID(citation["chunk_id"]), UUID(citation["document_id"]),
                 citation["version"], citation["content_hash"])).fetchone()
            if not row or sha256(row[0].encode()).hexdigest() != citation["chunk_hash"]:
                raise Stale()
        refs = report["supporting_evidence"]
        if refs:
            rows = conn.execute("""SELECT event_id,fingerprint FROM sentinel.observation
                WHERE tenant_id=%s AND event_id=ANY(%s::uuid[])""",
                (analyst.tenant, [UUID(i) for i, _ in refs])).fetchall()
            if {(str(i), h) for i, h in rows} != {tuple(ref) for ref in refs}:
                raise Stale()

    def start(self, analyst, incident, revision):
        result, digest = self._draft(analyst, incident, revision)
        with self.events.transaction(analyst, {"S"}) as conn:
            self._guard(conn, analyst, incident, revision, result["report"])
            conn.execute("""INSERT INTO sentinel.investigation_review
                (tenant_id,run_id,incident_id,revision,actor_id,grant_version,digest)
                VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (analyst.tenant, result["run_id"], incident, revision, analyst.actor,
                 analyst.version, digest))
            history(conn, analyst, "review_started", {"run": str(result["run_id"])}, incident, revision)
        return result

    def resume(self, analyst, run_id: UUID, decision=None):
        if decision not in (None, "approve", "reject", "escalate", "reinvestigate"):
            raise ValueError("Unknown disposition")
        key = (analyst.tenant, run_id, analyst.actor, analyst.version)
        with self.events.transaction(analyst, {"S"}) as conn:
            row = conn.execute("""SELECT incident_id,revision,digest FROM sentinel.investigation_review
                WHERE tenant_id=%s AND run_id=%s AND actor_id=%s AND grant_version=%s""", key).fetchone()
            if not row:
                raise LookupError()
        incident, revision, expected = row
        result, digest = self._draft(analyst, incident, revision)
        if digest != expected:
            raise Stale()
        if decision == "approve" and result["review"] != "pending_review":
            raise Conflict()
        with self.events.transaction(analyst, {"S"}) as conn:
            self._guard(conn, analyst, incident, revision, result["report"])
            # Events.transaction holds the tenant advisory lock. FOR UPDATE
            # would hide completed rows under the decide_once update policy.
            row = conn.execute("""SELECT decision FROM sentinel.investigation_review
                WHERE tenant_id=%s AND run_id=%s AND actor_id=%s AND grant_version=%s""",
                key).fetchone()
            if not row:
                raise Stale()
            if decision and row[0] and row[0] != decision:
                raise Conflict()
            if decision and not row[0]:
                changed = conn.execute("""UPDATE sentinel.investigation_review SET decision=%s
                    WHERE tenant_id=%s AND run_id=%s AND actor_id=%s AND grant_version=%s""",
                    (decision, *key))
                if changed.rowcount != 1:
                    raise Conflict()
                history(conn, analyst, "review_decided", {"run": str(run_id), "decision": decision},
                        incident, revision)
        return dict(run_id=str(run_id), report=result["report"], decision=decision or row[0])

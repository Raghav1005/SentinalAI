"""Phase 4 read-only evidence preview. No model, external tools or persistent state."""
from collections import Counter
from datetime import datetime
from time import monotonic
from typing import TypedDict
from uuid import UUID, uuid4

from langgraph.graph import END, START, StateGraph

from app.events.detect import severity
from app.events.service import Events, Stale
from app.policy import Grant, authorize


class State(TypedDict, total=False):
    run_id: UUID
    incident_id: UUID
    revision: int
    risk: int
    severity: str
    rules: tuple[str, ...]
    references: tuple[tuple[UUID, str], ...]
    counts: dict[str, int]
    gaps: tuple[str, ...]
    review: str


def preview(events: Events, analyst: Grant, incident: UUID, revision: int) -> State:
    """Run against a server-resolved grant. Never accept client graph state."""
    if type(revision) is not int or revision < 1 or not isinstance(incident, UUID):
        raise ValueError("Invalid snapshot")
    deadline = monotonic() + 120

    def check():
        if monotonic() >= deadline:
            raise TimeoutError("Investigation deadline exceeded")

    def snapshot():
        check()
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
        return dict(risk=detail["risk"], rules=tuple(sorted({a["rule"] for a in alerts})),
                    gaps=tuple(gaps))

    def logs(state: State):
        check()
        rows = events.timeline(analyst, incident, limit=100)
        if len(rows) == 100:
            check()
            more = events.timeline(analyst, incident, limit=1, cursor=UUID(rows[-1]["event_id"]),
                                   after=datetime.fromisoformat(rows[-1]["timestamp"]))
            if more:
                return dict(gaps=("timeline_limit",))
        if not rows:
            return dict(gaps=("empty_timeline",))
        refs = tuple((UUID(row["event_id"]), row["fingerprint"]) for row in rows)
        if len({ref[0] for ref in refs}) != len(refs):
            raise ValueError("Duplicate evidence")
        return dict(references=refs, counts=dict(Counter(row["event_type"] for row in rows)))

    def risk(state: State):
        check()
        return dict(severity=severity(state["risk"]))

    def verify(state: State):
        detail = snapshot()
        if not events.assigned(analyst, incident):
            raise PermissionError("Assignment revoked")
        check()
        if any(a["unavailable"] for a in detail["alerts"]):
            return dict(gaps=("missing_evidence",), references=(), counts={}, review="escalate")
        return dict(review="escalate" if state["gaps"] else "pending_review")

    graph = StateGraph(State)
    graph.add_node("supervisor", supervisor)
    graph.add_node("logs", logs)
    graph.add_node("risk", risk)
    graph.add_node("verify", verify)
    graph.add_edge(START, "supervisor")
    graph.add_conditional_edges("supervisor", lambda s: "risk" if s["gaps"] else "logs",
                                {"logs": "logs", "risk": "risk"})
    graph.add_edge("logs", "risk")
    graph.add_edge("risk", "verify")
    graph.add_edge("verify", END)
    initial = State(run_id=uuid4(), incident_id=incident, revision=revision)
    return graph.compile().invoke(initial, config={"recursion_limit": 6})

"""Internal analyst summaries. Only trusted startup code supplies routes and readers."""
import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from uuid import UUID, uuid4

from app.controls import audit
from app.database import scoped
from app.guardrails.pipeline import Pipeline
from app.llm_gateway.gateway import Pricing, Provider, Summary, summarize
from app.policy import Grant, authorize


@dataclass(frozen=True, repr=False)
class Route:
    provider: Provider
    pricing: Pricing


@dataclass(frozen=True, repr=False)
class Resource:
    tenant: UUID
    actor: UUID
    resource_id: UUID
    text: str


class SummaryGateway:
    def __init__(self, *, routes: Mapping[UUID, Route], pipeline: Pipeline,
                 open_connection: Callable, read_authorized: Callable[..., Resource | None]):
        self._routes = MappingProxyType(dict(routes))
        self._pipeline = pipeline
        self._connect = open_connection
        self._read = read_authorized

    async def run(self, session: Grant, resource_id: UUID) -> Summary:
        """Resolve content from a server-side assignment, never from request text."""
        request_id = uuid4()
        resource = None

        def resolve(conn, membership) -> Resource:
            current = Grant(session.tenant, session.actor, *membership, True)
            if current != session or current.role != "S" or not isinstance(resource_id, UUID):
                raise PermissionError()
            resource = self._read(conn, current, resource_id)
            if not isinstance(resource, Resource):
                raise PermissionError()
            authorize(current, session, resource.tenant, "investigate",
                      related=resource.actor == current.actor and resource.resource_id == resource_id)
            return resource

        def load() -> tuple[Route, Resource]:
            with self._connect() as conn, scoped(conn, session.tenant, session.actor) as membership:
                return self._routes[session.tenant], resolve(conn, membership)

        def record(event: str) -> None:
            if event not in {"reserved", "allowed", "denied"}:
                raise PermissionError()
            with self._connect() as conn, scoped(conn, session.tenant, session.actor) as membership:
                if event != "denied" and resolve(conn, membership) != resource:
                    raise PermissionError()
                audit(conn, session, request_id, "quota" if event == "reserved" else "gateway",
                      event != "denied")

        try:
            route, resource = await asyncio.to_thread(load)
        except Exception:
            try:
                await asyncio.to_thread(record, "denied")
            except Exception:
                raise PermissionError("Gateway audit unavailable") from None
            raise PermissionError("Gateway denied") from None
        return await summarize(resource.text, grant=session, open_connection=self._connect,
                               pipeline=self._pipeline, provider=route.provider,
                               pricing=route.pricing, audit=record)

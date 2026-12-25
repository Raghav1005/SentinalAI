"""One authenticated grant per adapter. All workers share PostgreSQL policy rows."""
from dataclasses import dataclass
from typing import Callable
from uuid import UUID, uuid4

from app.controls import Usage
from app.policy import Grant


@dataclass(frozen=True)
class DatabaseBudget:
    grant: Grant
    open_connection: Callable

    def _change(self, operation: str, ticket: UUID, usage: Usage) -> None:
        g = self.grant
        if not all(isinstance(item, UUID) for item in (g.tenant, g.actor, ticket)):
            raise PermissionError("Invalid budget scope")
        if operation == "reserve" and (not g.active or g.role not in {"S", "W"}):
            raise PermissionError("Invalid budget grant")
        with self.open_connection() as conn, conn.transaction():
            conn.execute("SET LOCAL ROLE sentinel_api")
            conn.execute("SET LOCAL statement_timeout = '3s'")
            conn.execute("SELECT set_config('app.tenant', %s, true), set_config('app.actor', %s, true)",
                         (str(g.tenant), str(g.actor)))
            result = conn.execute("SELECT sentinel.budget_change(%s::text,%s::uuid,%s::bigint,"
                                  "%s::bigint,%s::bigint)",
                                  (operation, ticket, usage.tokens, usage.micro_usd, g.version)).fetchone()
        # Commit an overrun freeze before signaling the rejected response.
        if result != (True,):
            raise PermissionError("Budget transition denied")

    def reserve(self, maximum: Usage) -> UUID:
        ticket = uuid4()
        self._change("reserve", ticket, maximum)
        return ticket

    def abandon(self, ticket: UUID, *, dispatched: bool) -> None:
        self._change("unknown" if dispatched else "release", ticket, Usage(0, 0))

    def settle(self, ticket: UUID, actual: Usage, *, over_limit=False) -> None:
        self._change("overrun" if over_limit else "settle", ticket, actual)

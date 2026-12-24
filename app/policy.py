"""Authorization decisions use server-resolved grants and object relationships."""
from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True)
class Grant:
    tenant: UUID
    actor: UUID
    role: str
    version: int
    active: bool


def authorize(current: Grant, session: Grant, tenant: UUID, action: str,
              *, related=False, internal=False):
    if (not current.active or current != session or current.tenant != tenant or
            not all(isinstance(x, UUID) for x in (tenant,current.actor))):
        raise PermissionError("Denied")
    if current.role == "A" and action in {"read_audit","manage_sources"}:
        return
    permissions = {"S":{"read_evidence","investigate"}, "V":{"read_redacted"},
                   "I":{"ingest"}, "W":{"run_lease"}}
    if (related is not True or action not in permissions.get(current.role, set())
            or (current.role == "W" and internal is not True)):
        raise PermissionError("Denied")

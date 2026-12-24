"""Single-process development controls. No persistence or cross-replica guarantees."""
from collections import deque
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from uuid import uuid4


@dataclass(frozen=True)
class Usage:
    tokens: int
    micro_usd: int

    def __post_init__(self):
        if any(type(x) is not int or x < 0 for x in (self.tokens, self.micro_usd)):
            raise ValueError("Invalid usage")


class Limits:
    """One instance per trusted budget scope. No automatic budget reset."""
    def __init__(self, requests, cap, clock=monotonic):
        if type(requests) is not int or requests < 1:
            raise ValueError("Invalid quota")
        self.requests, self.cap, self.clock = requests, cap, clock
        self.lock = Lock()
        self.times = deque()
        self.pending = {}
        self.total = Usage(0, 0)
        self.frozen = False

    def reserve(self, maximum: Usage):
        with self.lock:
            now = self.clock()
            while self.times and self.times[0] <= now-60:
                self.times.popleft()
            projected = Usage(self.total.tokens+maximum.tokens,
                              self.total.micro_usd+maximum.micro_usd)
            if (self.frozen or len(self.times) >= self.requests or
                    projected.tokens > self.cap.tokens or projected.micro_usd > self.cap.micro_usd):
                raise PermissionError("Limit reached")
            ticket = uuid4()
            self.pending[ticket] = maximum
            self.total = projected
            self.times.append(now)
            return ticket

    def settle(self, ticket, actual: Usage):
        with self.lock:
            reserved = self.pending.pop(ticket)
            self.total = Usage(self.total.tokens-reserved.tokens+actual.tokens,
                               self.total.micro_usd-reserved.micro_usd+actual.micro_usd)
            if actual.tokens > reserved.tokens or actual.micro_usd > reserved.micro_usd:
                self.frozen = True
                raise PermissionError("Usage exceeded reservation")


def audit(conn, grant, request_id, action, allowed):
    """Use an independent scoped transaction so denials survive business rollback."""
    conn.execute("INSERT INTO sentinel.audit(tenant_id,actor_id,request_id,action,allowed) "
                 "VALUES (%s,%s,%s,%s,%s)", (grant.tenant, grant.actor, request_id, action, allowed))

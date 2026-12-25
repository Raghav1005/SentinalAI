"""Single-process development controls. No persistence or cross-replica guarantees."""
from collections import deque
from math import ceil
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from uuid import uuid4


class BrowserQuota:
    """Atomic sliding windows across all scopes, local to one development process."""

    def __init__(self, clock=monotonic):
        self.clock = clock
        self.lock = Lock()
        self.windows = {}

    def login(self, address: str) -> int:
        return self._charge({("login", address): 10})

    def interactive(self, grant) -> int:
        return self._charge({("actor", grant.tenant, grant.actor): 60,
                             ("tenant", grant.tenant): 300})

    def _charge(self, scopes) -> int:
        with self.lock:
            now = self.clock()
            for key, events in list(self.windows.items()):
                while events and events[0] <= now - 60:
                    events.popleft()
                if not events:
                    del self.windows[key]
            wait = 0
            for key, limit in scopes.items():
                events = self.windows.get(key, ())
                if len(events) >= limit:
                    wait = max(wait, 1, ceil(events[0] + 60 - now))
            if not wait:
                for key in scopes:
                    self.windows.setdefault(key, deque()).append(now)
            return wait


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
        self.unconfirmed = Usage(0, 0)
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

    def abandon(self, ticket, *, dispatched: bool):
        """Only release the charge when we know the provider never received the call."""
        with self.lock:
            reserved = self.pending.pop(ticket)
            if dispatched:
                self.unconfirmed = Usage(self.unconfirmed.tokens + reserved.tokens,
                                         self.unconfirmed.micro_usd + reserved.micro_usd)
            else:
                self.total = Usage(self.total.tokens - reserved.tokens,
                                   self.total.micro_usd - reserved.micro_usd)

    def settle(self, ticket, actual: Usage, *, over_limit=False):
        with self.lock:
            reserved = self.pending.pop(ticket)
            self.total = Usage(self.total.tokens-reserved.tokens+actual.tokens,
                               self.total.micro_usd-reserved.micro_usd+actual.micro_usd)
            if over_limit or actual.tokens > reserved.tokens or actual.micro_usd > reserved.micro_usd:
                self.frozen = True
                raise PermissionError("Usage exceeded reservation")


def audit(conn, grant, request_id, action, allowed):
    """Use an independent scoped transaction so denials survive business rollback."""
    conn.execute("INSERT INTO sentinel.audit(tenant_id,actor_id,request_id,action,allowed) "
                 "VALUES (%s,%s,%s,%s,%s)", (grant.tenant, grant.actor, request_id, action, allowed))

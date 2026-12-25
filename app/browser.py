"""Local single-process OIDC browser sessions. No credentials in browser storage."""
from dataclasses import dataclass
from secrets import compare_digest, token_urlsafe
from time import monotonic
from typing import Protocol
from uuid import UUID

from fastapi import HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from app.auth import Login, consume
from app.policy import Grant
from app.controls import BrowserQuota

CHALLENGE = "__Host-challenge"
SESSION = "__Host-session"
COOKIE = dict(secure=True, httponly=True, samesite="lax", path="/")


class Identity(Protocol):
    async def exchange(self, code: str, login: Login) -> tuple[str, str]: ...
    async def resolve(self, subject: tuple[str, str], *, request_id: UUID,
                      previous: Grant | None = None) -> Grant: ...
    async def revoke(self, subject: tuple[str, str]) -> None: ...


@dataclass(repr=False)
class Session:
    subject: tuple[str, str]
    grant: Grant
    csrf: str
    created: float
    seen: float

    def expired(self, now):
        return now - self.created >= 28800 or now - self.seen >= 900


def install(api, settings, identity: Identity | None, *, knowledge=None, events=None):
    pending: dict[str, Login] = {}
    sessions: dict[str, Session] = {}
    quota = BrowserQuota()

    def enforce(wait):
        if wait:
            raise HTTPException(429, headers={"Retry-After": str(wait)})

    async def resolve(request, subject, previous=None):
        try:
            grant = await identity.resolve(subject, request_id=UUID(request.state.request_id),
                                           previous=previous)
        except ConnectionError:
            raise HTTPException(503) from None
        if not isinstance(grant, Grant) or not grant.active or grant.role not in {"A","S","V"}:
            raise HTTPException(403)
        return grant

    @api.get("/v1/auth/login")
    async def login(request: Request):
        if identity is None:
            raise HTTPException(503)
        enforce(quota.login(request.client.host))
        now = monotonic()
        for key in list(pending):
            if pending[key].expires <= now:
                pending.pop(key)
        pending.pop(request.cookies.get(CHALLENGE), None)
        if len(pending) >= 256:
            raise HTTPException(429)
        key = token_urlsafe(32)
        pending[key] = Login()
        reply = RedirectResponse(pending[key].redirect(settings), 302)
        reply.set_cookie(CHALLENGE, key, max_age=180, **COOKIE)
        return reply

    @api.get("/v1/auth/callback")
    async def callback(request: Request):
        if identity is None:
            raise HTTPException(503)
        query = request.query_params
        if set(query) - {"code","state","iss","session_state"} or query.get("iss", settings.issuer) != settings.issuer:
            raise HTTPException(400)
        for arg in ("code", "state"):
            if len(query.getlist(arg)) != 1 or not 0 < len(query[arg]) <= 2048 or not query[arg].isascii():
                raise HTTPException(400)
        try:
            challenge = consume(pending, request.cookies.get(CHALLENGE), query["state"])
            subject = await identity.exchange(query["code"], challenge)
            if subject[0] != settings.issuer or not subject[1]:
                raise PermissionError()
            grant = await resolve(request, subject)
        except PermissionError:
            raise HTTPException(401) from None
        now = monotonic()
        for key in list(sessions):
            if sessions[key].expired(now):
                sessions.pop(key)
        sessions.pop(request.cookies.get(SESSION), None)
        if len(sessions) >= 1024:
            raise HTTPException(503)
        sid = token_urlsafe(32)
        sessions[sid] = Session(subject, grant, token_urlsafe(32), now, now)
        reply = RedirectResponse("/", 302)
        reply.delete_cookie(CHALLENGE, **COOKIE)
        reply.set_cookie(SESSION, sid, max_age=28800, **COOKIE)
        return reply

    def current(request):
        sid = request.cookies.get(SESSION)
        record = sessions.get(sid)
        if not record or record.expired(monotonic()):
            sessions.pop(sid, None)
            raise HTTPException(401)
        return sid, record

    @api.get("/v1/me")
    async def me(request: Request):
        sid, record = current(request)
        enforce(quota.interactive(record.grant))
        try:
            if await resolve(request, record.subject, record.grant) != record.grant:
                raise HTTPException(403)
        except HTTPException as error:
            if error.status_code == 403:
                sessions.pop(sid, None)
            raise
        except PermissionError:
            sessions.pop(sid, None)
            raise HTTPException(403) from None
        if current(request)[1] is not record:
            raise HTTPException(401)
        record.seen = monotonic()
        return dict(actor=record.grant.actor, tenant=record.grant.tenant,
                    role=record.grant.role, csrf=record.csrf)

    def require_csrf(request, record):
        csrf = request.headers.getlist("x-csrf-token")
        if (request.headers.getlist("origin") != [settings.origin] or len(csrf) != 1
                or not csrf[0].isascii() or not compare_digest(csrf[0], record.csrf)):
            raise HTTPException(403)

    if events is not None:
        events.install(api, current, me, require_csrf)

    if knowledge is not None:
        from app.rag.api import install_search

        async def authenticate(request):
            _, record = current(request)
            require_csrf(request, record)
            await me(request)
            if record.grant.role != "S":
                raise HTTPException(403)
            return record

        install_search(api, knowledge, authenticate, current)

    @api.post("/v1/auth/logout")
    async def logout(request: Request):
        sid, record = current(request)
        require_csrf(request, record)
        sessions.pop(sid)
        await identity.revoke(record.subject)
        reply = Response(status_code=204)
        reply.delete_cookie(SESSION, **COOKIE)
        return reply

"""Private ASGI boundary. Direct TLS, no forwarded identity headers."""
import asyncio
from contextlib import asynccontextmanager
import json
import logging
from time import perf_counter
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.responses import JSONResponse
from starlette.exceptions import HTTPException
from starlette.datastructures import Headers

from app.core.config import load_settings

LOG = logging.getLogger("sentinel.http")
LIMIT = 65536
AUTH_ACTIONS = {
    "/v1/knowledge/search": "session",
    "/v1/operations": "session",
    "/v1/auth/login": "challenge", "/v1/auth/callback": "callback",
    "/v1/me": "session", "/v1/auth/logout": "logout",
}
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
}


class Boundary:
    def __init__(self, app, origin, record_event=None, events_enabled=False):
        self.events_enabled = events_enabled
        self.app = app
        self.origin = origin
        self.record_event = record_event

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = perf_counter()
        rid = uuid4().hex
        scope.setdefault("state", {})["request_id"] = rid
        status = 500
        sent = False
        action = None
        audit_failed = False

        async def emit(message):
            nonlocal sent, status, audit_failed
            if message["type"] == "http.response.start":
                if action and self.record_event and not audit_failed:
                    audit_failed = True
                    try:
                        await asyncio.to_thread(self.record_event, UUID(rid), action, message["status"])
                    except Exception:
                        LOG.error(json.dumps(dict(request_id=rid, action="audit_unavailable")))
                        raise ConnectionError("Audit unavailable") from None
                    audit_failed = False
                sent = True
                status = message["status"]
                message["headers"].extend((k.lower().encode(), v.encode())
                                          for k, v in (HEADERS | {"X-Request-ID": rid}).items())
            await send(message)

        async def reject(code):
            await JSONResponse({"code": f"http_{code}", "request_id": rid}, code)(scope, receive, emit)

        try:
            async with asyncio.timeout(10):
                h = Headers(scope=scope)
                if scope["scheme"] != "https" or h.getlist("host") != [self.origin[8:]]:
                    return await reject(400)
                if h.getlist("origin") not in ([], [self.origin]):
                    return await reject(403)
                if (scope.get("client") or (None,))[0] not in ("127.0.0.1", "::1"):
                    return await reject(404)
                action = AUTH_ACTIONS.get(scope["path"])
                intake = self.events_enabled and scope["path"] == "/v1/events" and scope["method"] == "POST"
                if self.events_enabled and (intake or scope["path"].startswith(("/v1/incidents", "/v1/runs/", "/v1/reports/", "/v1/operations/"))):
                    action = "session"
                limit = 1024 * 1024 if intake else LIMIT
                lengths = h.getlist("content-length")
                if lengths:
                    size = lengths[0]
                    if (len(lengths) != 1 or "transfer-encoding" in h or not size.isascii()
                            or not size.isdigit() or len(size) > 12):
                        return await reject(400)
                    if int(size) > limit:
                        return await reject(413)
                body = bytearray()
                while True:
                    msg = await receive()
                    if msg["type"] == "http.disconnect":
                        status = 499
                        return
                    chunk = msg.get("body", b"")
                    if len(body) + len(chunk) > limit:
                        return await reject(413)
                    body.extend(chunk)
                    if not msg.get("more_body"):
                        break
                if lengths and len(body) != int(size):
                    return await reject(400)
                if body and scope["method"] in ("GET", "HEAD"):
                    return await reject(400)
                media = h.get("content-type", "").split(";")[0].strip().lower()
                if body and media != "application/json" and not (intake and media == "text/csv"):
                    return await reject(415)
                consumed = False

                async def replay():
                    nonlocal consumed
                    if consumed:
                        return await receive()
                    consumed = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}

                await self.app(scope, replay, emit)
        except Exception as exc:
            if sent:
                raise RuntimeError("Response interrupted") from None
            await reject(503 if audit_failed else 504 if isinstance(exc, TimeoutError) else 500)
        finally:
            LOG.info(json.dumps(dict(request_id=rid, action="http", result=status,
                                     duration_ms=round((perf_counter()-started)*1000, 3))))


@asynccontextmanager
async def lifespan(app):
    app.state.started = True
    try:
        yield
    finally:
        app.state.started = False


def create_app(*, identity=None, database_ca=None, issuer_ca=None, database_port=5432,
               knowledge=None, events=None):
    settings = load_settings()
    record_event = None
    resolver = None
    if database_ca is not None:
        from pathlib import Path
        from app.database import MembershipResolver
        from app.keycloak import Keycloak
        ca = Path(database_ca)
        if identity is not None or not ca.is_absolute() or not ca.is_file():
            raise ValueError("Expected an absolute database CA path and no identity override")
        if type(database_port) is not int or not 1 <= database_port <= 65535:
            raise ValueError("Invalid database port")
        resolver = MembershipResolver(settings, ca, database_port)
        identity = Keycloak(settings, resolver, issuer_ca=issuer_ca)
        record_event = resolver.record_event
    api = FastAPI(lifespan=lifespan, docs_url=None, openapi_url=None, redoc_url=None,
                  redirect_slashes=False)
    api.add_middleware(Boundary, origin=settings.origin, record_event=record_event,
                       events_enabled=events is not None)
    from app.browser import install
    install(api, settings, identity, knowledge=knowledge, events=events)

    @api.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        return JSONResponse({"code": "http_422", "request_id": request.state.request_id}, 422)

    @api.exception_handler(HTTPException)
    async def safe_error(request: Request, exc: HTTPException):
        headers = {}
        if exc.status_code == 429:
            headers["Retry-After"] = (exc.headers or {}).get("Retry-After", "60")
        return JSONResponse({"code": f"http_{exc.status_code}",
                             "request_id": request.state.request_id}, exc.status_code, headers=headers)

    @api.get("/live")
    async def live():
        return {"status": "live"}

    @api.get("/ready")
    async def ready():
        if resolver is not None and getattr(api.state, "started", False):
            try:
                async with asyncio.timeout(4):
                    if await identity.ready() and await asyncio.to_thread(resolver.ready):
                        return {"status":"ready"}
            except Exception:
                LOG.warning("Identity readiness check failed")
        return JSONResponse({"status": "unavailable"}, 503)

    return api

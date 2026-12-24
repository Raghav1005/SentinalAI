"""Private ASGI boundary. Direct TLS, no forwarded identity headers."""
import asyncio
from contextlib import asynccontextmanager
import json
import logging
from time import perf_counter
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.responses import JSONResponse
from starlette.exceptions import HTTPException
from starlette.datastructures import Headers

from app.core.config import load_settings

LOG = logging.getLogger("sentinel.http")
LIMIT = 65536
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
}


class Boundary:
    def __init__(self, app, origin):
        self.app = app
        self.origin = origin

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = perf_counter()
        rid = uuid4().hex
        scope.setdefault("state", {})["request_id"] = rid
        status = 500
        sent = False

        async def emit(message):
            nonlocal sent, status
            if message["type"] == "http.response.start":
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
                lengths = h.getlist("content-length")
                if lengths:
                    size = lengths[0]
                    if (len(lengths) != 1 or "transfer-encoding" in h or not size.isascii()
                            or not size.isdigit() or len(size) > 12):
                        return await reject(400)
                    if int(size) > LIMIT:
                        return await reject(413)
                body = bytearray()
                while True:
                    msg = await receive()
                    if msg["type"] == "http.disconnect":
                        status = 499
                        return
                    chunk = msg.get("body", b"")
                    if len(body) + len(chunk) > LIMIT:
                        return await reject(413)
                    body.extend(chunk)
                    if not msg.get("more_body"):
                        break
                if lengths and len(body) != int(size):
                    return await reject(400)
                if body and scope["method"] in ("GET", "HEAD"):
                    return await reject(400)
                if body and h.get("content-type", "").split(";")[0].lower() != "application/json":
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
            await reject(504 if isinstance(exc, TimeoutError) else 500)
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


def create_app(*, identity=None):
    settings = load_settings()
    api = FastAPI(lifespan=lifespan, docs_url=None, openapi_url=None, redoc_url=None,
                  redirect_slashes=False)
    api.add_middleware(Boundary, origin=settings.origin)
    from app.browser import install
    install(api, settings, identity)

    @api.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        return JSONResponse({"code": "http_422", "request_id": request.state.request_id}, 422)

    @api.exception_handler(HTTPException)
    async def safe_error(request: Request, exc: HTTPException):
        return JSONResponse({"code": f"http_{exc.status_code}",
                             "request_id": request.state.request_id}, exc.status_code)

    @api.get("/live")
    async def live():
        return {"status": "live"}

    @api.get("/ready")
    async def ready():
        # No readiness until database, identity, audit and policy checks are wired.
        return JSONResponse({"status": "unavailable"}, 503)

    return api

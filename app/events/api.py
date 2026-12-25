"""Opt-in synthetic intake. Machines and browser sessions have separate boundaries."""
import asyncio
import csv
from datetime import datetime
from hashlib import sha256
import json
import re
from uuid import UUID

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict
from starlette.responses import JSONResponse

from app.events.normalize import Source
from app.events.service import Events, Conflict, Limited, Stale


class Assignment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyst: UUID
    viewer: UUID | None = None


class Disposition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    reason: str


def header(request, name):
    values = request.headers.getlist(name)
    if len(values) != 1:
        raise HTTPException(400)
    return values[0]


def command(request):
    try:
        return UUID(header(request, "idempotency-key"))
    except ValueError:
        raise HTTPException(400) from None


async def invoke(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except (csv.Error, json.JSONDecodeError, UnicodeError):
        raise HTTPException(400) from None
    except (ValueError, OverflowError):
        raise HTTPException(422) from None
    except Limited:
        raise HTTPException(429) from None
    except PermissionError:
        raise HTTPException(403) from None
    except LookupError:
        raise HTTPException(404) from None
    except Conflict:
        raise HTTPException(409) from None
    except Stale:
        raise HTTPException(412) from None
    except Exception:
        raise HTTPException(503) from None


class EventEndpoints:
    """Startup supplies SHA-256 digests of random 256-bit fixture tokens."""
    def __init__(self, service: Events, sources: dict[str, Source]):
        self.service = service
        self.sources = dict(sources)
        if any(not re.fullmatch("[a-f0-9]{64}", key) or src.grant.role != "I"
               or src.grant.tenant != service.context.tenant for key, src in sources.items()):
            raise ValueError("Invalid source registration")

    def install(self, api, current, me, csrf):
        service = self.service

        @api.post("/v1/events", status_code=202)
        async def ingest(request: Request):
            headers = request.headers.getlist("authorization")
            if len(headers) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43,128}", headers[0]):
                raise HTTPException(401)
            source = self.sources.get(sha256(headers[0][7:].encode()).hexdigest())
            if not source or request.cookies or request.query_params:
                raise HTTPException(403)
            media = header(request, "content-type").split(";")[0].strip().lower()
            if media not in ("application/json", "text/csv") or "content-encoding" in request.headers:
                raise HTTPException(415)
            return await invoke(service.ingest, source, command(request), await request.body(), media)

        async def browser(request, fn, *args, **kwargs):
            _, record = current(request)
            if request.method != "GET":
                csrf(request, record)
            await me(request)
            result = await invoke(fn, record.grant, *args, **kwargs)
            if current(request)[1] is not record:
                raise HTTPException(401)
            headers = {"ETag": f'"{result["revision"]}"'} if isinstance(result, dict) else {}
            return JSONResponse(result, headers=headers)

        @api.get("/v1/incidents")
        async def incidents(request: Request, status: str | None = None, level: str | None = None,
                            start: datetime | None = None, end: datetime | None = None, query: str = "",
                            before: datetime | None = None, cursor: UUID | None = None, limit: int = 50):
            return await browser(request, service.incidents, status=status, level=level, start=start,
                                 end=end, query=query, before=before, cursor=cursor, limit=limit)

        @api.get("/v1/incidents/{incident}")
        async def detail(request: Request, incident: UUID):
            return await browser(request, service.detail, incident)

        @api.get("/v1/incidents/{incident}/events")
        async def timeline(request: Request, incident: UUID, after: datetime | None = None,
                           cursor: UUID | None = None, limit: int = 50):
            return await browser(request, service.timeline, incident, after=after, cursor=cursor, limit=limit)

        async def update(request, incident, body):
            tag = header(request, "if-match")
            if not re.fullmatch(r'"[1-9][0-9]{0,17}"', tag):
                raise HTTPException(400)
            return await browser(request, service.update, incident, int(tag[1:-1]), command(request),
                                 **body.model_dump())

        @api.patch("/v1/incidents/{incident}/assignment")
        async def assign(request: Request, incident: UUID, body: Assignment):
            return await update(request, incident, body)

        @api.patch("/v1/incidents/{incident}/status")
        async def disposition(request: Request, incident: UUID, body: Disposition):
            return await update(request, incident, body)

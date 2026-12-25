"""Opt-in browser boundary for assigned incidents. Search only, no import or generation."""
import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app.policy import Grant, authorize
from app.rag.search import Retrieval, Answer


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: UUID
    query: str = Field(min_length=1, max_length=2048)
    source: str | None = Field(default=None, max_length=16)
    identifier: str | None = Field(default=None, max_length=64)
    platform: str | None = Field(default=None, max_length=64)
    category: str | None = Field(default=None, max_length=32)


@dataclass(frozen=True)
class SearchService:
    engine: Retrieval
    assigned: Callable[[Grant, UUID], bool]

    def search(self, grant: Grant, item: SearchRequest) -> Answer:
        def check():
            authorize(grant, grant, grant.tenant, "investigate",
                      related=self.assigned(grant, item.incident_id))

        check()
        result = self.engine.search(grant, item.query, source=item.source, identifier=item.identifier,
                                    platform=item.platform, category=item.category)
        check()
        self.engine.validate(grant, result.evidence)
        return result


def install_search(api, service: SearchService, authenticate, current):
    @api.post("/v1/knowledge/search", response_model=Answer)
    async def search(request: Request, item: SearchRequest):
        record = await authenticate(request)
        try:
            result = await asyncio.to_thread(service.search, record.grant, item)
        except PermissionError:
            raise HTTPException(403) from None
        except ValueError:
            raise HTTPException(422) from None
        except Exception:
            raise HTTPException(503) from None
        if current(request)[1] is not record:
            raise HTTPException(401)
        return result

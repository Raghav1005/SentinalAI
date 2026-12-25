"""Internal only. No network provider registered in development."""
import asyncio
import json
from dataclasses import dataclass
from typing import Protocol
from opentelemetry import trace
from app.controls import Usage
from pydantic import BaseModel, ConfigDict, Field


class Summary(BaseModel):
    """A data-only summary. The model cannot supply actions or tool arguments."""
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    summary: str = Field(min_length=1, max_length=2048)
    uncertainty: str = Field(min_length=1, max_length=1024)


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def inspect_summary(text, pipeline):
    if type(text) is not str or len(text) > 16384:
        raise ValueError("Invalid envelope")
    # Decode before inspection so JSON escapes cannot hide sensitive fields.
    parsed = Summary.model_validate(json.loads(text, object_pairs_hook=_unique_fields))
    return Summary(summary=pipeline.inspect(parsed.summary),
                   uncertainty=pipeline.inspect(parsed.uncertainty))


@dataclass(frozen=True, repr=False)
class Response:
    text: str
    input_tokens: int
    output_tokens: int


class Provider(Protocol):
    def upper_bound(self, text: str) -> int: ...
    async def generate(self, text: str, max_output: int) -> Response: ...


@dataclass(frozen=True)
class Pricing:
    # Integer micro-USD per million tokens. Round up once per call.
    input_rate: int
    output_rate: int

    def usage(self, inputs, outputs):
        values = (inputs, outputs, self.input_rate, self.output_rate)
        if any(type(x) is not int or x < 0 for x in values) or inputs == 0:
            raise ValueError("Invalid accounting")
        cost = (inputs*self.input_rate + outputs*self.output_rate + 999999)//1000000
        return Usage(inputs+outputs, cost)


async def invoke(prompt, *, pipeline, provider: Provider, pricing, limits, audit, tracer=None,
                 structured=False):
    tracer = tracer or trace.get_tracer("sentinel.gateway")
    with tracer.start_as_current_span("llm.invoke", record_exception=False,
                                      set_status_on_exception=False) as span:
        span.set_attribute("gateway.allowed", False)
        ticket = None
        dispatched = False
        try:
            safe = pipeline.inspect(prompt)
            ceiling = provider.upper_bound(safe)
            ticket = limits.reserve(pricing.usage(ceiling, 256))
            audit("reserved")
            async with asyncio.timeout(10):
                dispatched = True
                result = await provider.generate(safe, 256)
            if not isinstance(result, Response):
                raise ValueError("Invalid provider response")
            actual = pricing.usage(result.input_tokens, result.output_tokens)
            over_limit = result.input_tokens > ceiling or result.output_tokens > 256
            completed, ticket = ticket, None
            limits.settle(completed, actual, over_limit=over_limit)
            span.set_attribute("usage.input_tokens", result.input_tokens)
            span.set_attribute("usage.output_tokens", result.output_tokens)
            span.set_attribute("usage.micro_usd", actual.micro_usd)
            answer = (inspect_summary(result.text, pipeline) if structured
                      else pipeline.inspect(result.text))
            audit("allowed")
            span.set_attribute("gateway.allowed", True)
            return answer
        except (Exception, asyncio.CancelledError) as exc:
            # No retry or refund when provider usage is unknown.
            if ticket is not None:
                limits.abandon(ticket, dispatched=dispatched)
                span.set_attribute("usage.unconfirmed", dispatched)
            try:
                audit("denied")
            except Exception:
                raise PermissionError("Audit unavailable") from None
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise PermissionError("Gateway denied") from None

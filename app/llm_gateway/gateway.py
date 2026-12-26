"""Internal only. No network provider registered in development."""
import asyncio
import json
from dataclasses import dataclass
from typing import Awaitable, Callable, Protocol, runtime_checkable
from time import perf_counter_ns
from opentelemetry import trace
from app import operations
from app.controls import Usage
from app.llm_gateway.budget import DatabaseBudget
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
    inspected = Summary(summary=pipeline.inspect(parsed.summary),
                        uncertainty=pipeline.inspect(parsed.uncertainty))
    # Masking or normalization must never manufacture an exact evidence match.
    if inspected.uncertainty == "extractive" and inspected != parsed:
        raise PermissionError("Extractive output changed during inspection")
    return inspected


@dataclass(frozen=True, repr=False)
class Response:
    text: str
    input_tokens: int
    output_tokens: int


class Provider(Protocol):
    def upper_bound(self, text: str) -> int: ...
    async def generate(self, text: str, max_output: int) -> Response: ...


@runtime_checkable
class Preflight(Protocol):
    async def prepare_dispatch(self) -> Callable[[str, int], Awaitable[Response]]: ...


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
            started = perf_counter_ns()
            safe = await asyncio.to_thread(pipeline.inspect, prompt)
            span.set_attribute("latency.input_guard_ms", (perf_counter_ns()-started)/1e6)
            ceiling = provider.upper_bound(safe)
            maximum = pricing.usage(ceiling, 256)
            span.set_attribute("estimate.max_tokens", maximum.tokens)
            span.set_attribute("estimate.max_micro_usd", maximum.micro_usd)
            reservation = asyncio.create_task(asyncio.to_thread(limits.reserve, maximum))
            try:
                ticket = await asyncio.shield(reservation)
            except asyncio.CancelledError:
                # A DB worker may commit after its caller is cancelled.
                ticket = await reservation
                raise
            if isinstance(provider, Preflight):
                # Metadata checks never receive the prompt. Release on failure before dispatch.
                async with asyncio.timeout(5):
                    generate = await provider.prepare_dispatch()
            else:
                generate = provider.generate
            await asyncio.to_thread(audit, "reserved")
            started = perf_counter_ns()
            try:
                async with asyncio.timeout(10):
                    dispatched = True
                    operations.dispatched()
                    result = await generate(safe, 256)
            finally:
                span.set_attribute("latency.provider_ms", (perf_counter_ns()-started)/1e6)
            if not isinstance(result, Response):
                raise ValueError("Invalid provider response")
            actual = pricing.usage(result.input_tokens, result.output_tokens)
            operations.reported(result.input_tokens, result.output_tokens, actual.micro_usd)
            over_limit = result.input_tokens > ceiling or result.output_tokens > 256
            completed, ticket = ticket, None
            await asyncio.to_thread(limits.settle, completed, actual, over_limit=over_limit)
            span.set_attribute("usage.input_tokens", result.input_tokens)
            span.set_attribute("usage.output_tokens", result.output_tokens)
            span.set_attribute("usage.micro_usd", actual.micro_usd)
            started = perf_counter_ns()
            answer = (await asyncio.to_thread(inspect_summary, result.text, pipeline) if structured
                      else await asyncio.to_thread(pipeline.inspect, result.text))
            span.set_attribute("latency.output_guard_ms", (perf_counter_ns()-started)/1e6)
            await asyncio.to_thread(audit, "allowed")
            span.set_attribute("gateway.allowed", True)
            return answer
        except (Exception, asyncio.CancelledError) as exc:
            # No retry or refund when provider usage is unknown.
            try:
                if ticket is not None:
                    await asyncio.to_thread(limits.abandon, ticket, dispatched=dispatched)
                    span.set_attribute("usage.unconfirmed", dispatched)
                await asyncio.to_thread(audit, "denied")
            except Exception:
                raise PermissionError("Audit unavailable") from None
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise PermissionError("Gateway denied") from None


async def summarize(prompt, *, grant, open_connection, pipeline, provider, pricing, audit):
    """Internal call after resource authorization. No in-memory budget fallback."""
    return await invoke(prompt, pipeline=pipeline, provider=provider, pricing=pricing,
                        limits=DatabaseBudget(grant, open_connection), audit=audit,
                        structured=True)

"""Internal only. No network provider registered in development."""
import asyncio
from dataclasses import dataclass
from typing import Protocol
from opentelemetry import trace
from app.controls import Usage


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


async def invoke(prompt, *, pipeline, provider: Provider, pricing, limits, audit, tracer=None):
    tracer = tracer or trace.get_tracer("sentinel.gateway")
    with tracer.start_as_current_span("llm.invoke", record_exception=False,
                                      set_status_on_exception=False) as span:
        span.set_attribute("gateway.allowed", False)
        try:
            safe = pipeline.inspect(prompt)
            ceiling = provider.upper_bound(safe)
            ticket = limits.reserve(pricing.usage(ceiling, 256))
            audit("reserved")
            async with asyncio.timeout(10):
                result = await provider.generate(safe, 256)
            actual = pricing.usage(result.input_tokens, result.output_tokens)
            limits.settle(ticket, actual)
            span.set_attribute("usage.input_tokens", result.input_tokens)
            span.set_attribute("usage.output_tokens", result.output_tokens)
            span.set_attribute("usage.micro_usd", actual.micro_usd)
            if result.input_tokens > ceiling or result.output_tokens > 256:
                raise PermissionError()
            answer = pipeline.inspect(result.text)
            audit("allowed")
            span.set_attribute("gateway.allowed", True)
            return answer
        except Exception:
            # No retry or refund when provider usage is unknown.
            try:
                audit("denied")
            except Exception:
                raise PermissionError("Audit unavailable") from None
            raise PermissionError("Gateway denied") from None

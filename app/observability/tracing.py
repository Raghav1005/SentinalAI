"""Local-only tracing. Propagate traceparent only across trusted internal hops."""
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator


def local_provider(exporter):
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider


def internal_headers():
    carrier = {}
    TraceContextTextMapPropagator().inject(carrier)
    return {k:v for k,v in carrier.items() if k == "traceparent"}


def internal_parent(headers):
    return TraceContextTextMapPropagator().extract({"traceparent":headers.get("traceparent","")})

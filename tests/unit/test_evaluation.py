from unittest import IsolatedAsyncioTestCase
from unittest.mock import Mock, AsyncMock
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from app.observability.tracing import local_provider, internal_headers, internal_parent
from app.evaluation.runner import evaluate
from app.guardrails.pipeline import SECRET
from app.controls import Limits, Usage
from app.llm_gateway.gateway import invoke, Response, Pricing


class EvaluationTests(IsolatedAsyncioTestCase):
    def test_scores(self):
        results = evaluate([("key","password=synthetic",True),("key","miss",True),
                            ("clean","ok",False)],lambda s:bool(SECRET.search(s)))
        self.assertEqual(results["key"]["recall"],0.5)
        self.assertIsNone(results["clean"]["precision"])
        self.assertGreaterEqual(results["key"]["p95_ms"],0)

    async def test_trace(self):
        exporter = InMemorySpanExporter()
        provider = local_provider(exporter)
        self.addCleanup(provider.shutdown)
        tracer = provider.get_tracer("test")
        with tracer.start_as_current_span("source") as root:
            headers = internal_headers()
        self.assertEqual(set(headers),{"traceparent"})
        model = Mock()
        model.upper_bound.return_value = 10
        model.generate = AsyncMock(return_value=Response("private-answer",7,2))
        with tracer.start_as_current_span("worker",context=internal_parent(headers)):
            await invoke("private-input",pipeline=Mock(inspect=lambda x:x),provider=model,
                         pricing=Pricing(1000,1000),limits=Limits(1,Usage(300,10)),
                         audit=Mock(),tracer=tracer)
        spans = exporter.get_finished_spans()
        self.assertEqual(len(spans),3)
        for span in spans:
            self.assertEqual(span.context.trace_id,root.get_span_context().trace_id)
            self.assertNotIn("private-",span.to_json())
        self.assertEqual(spans[1].attributes["usage.output_tokens"],2)
        self.assertEqual(spans[1].attributes["estimate.max_tokens"],266)
        self.assertEqual(spans[1].attributes["estimate.max_micro_usd"],1)
        for stage in ("input_guard", "provider", "output_guard"):
            self.assertGreaterEqual(spans[1].attributes[f"latency.{stage}_ms"], 0)

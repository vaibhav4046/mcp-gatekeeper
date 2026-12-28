"""Traces, metrics and structured logs for gatekeeper decisions.

The library uses only the OpenTelemetry API, so it does nothing until an SDK is configured.
`setup()` configures one when OTEL_EXPORTER_OTLP_ENDPOINT or GATEKEEPER_OTEL=console is set
(install the `otel` extra). SQL text, row data and refusal reasons are never recorded here;
the redacted SQL stays in the audit trace.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Coroutine
from typing import TYPE_CHECKING, Any, ParamSpec

from opentelemetry import metrics, trace

if TYPE_CHECKING:
    from .proxy import Result

P = ParamSpec("P")
log = logging.getLogger("mcp_gatekeeper.decision")
_tracer = trace.get_tracer("mcp_gatekeeper")
_meter = metrics.get_meter("mcp_gatekeeper")
_decisions = _meter.create_counter("gatekeeper.decisions", unit="{decision}", description="Gatekeeper decisions by verdict")
_duration = _meter.create_histogram("gatekeeper.duration", unit="ms", description="Time to decide and run one operation")


def observed(
    operation: str,
) -> Callable[[Callable[P, Coroutine[Any, Any, Result]]], Callable[P, Coroutine[Any, Any, Result]]]:
    """Wrap a gatekeeper operation in a span, count its verdict and log one record."""

    def wrap(fn: Callable[P, Coroutine[Any, Any, Result]]) -> Callable[P, Coroutine[Any, Any, Result]]:
        @functools.wraps(fn)
        async def run(*args: P.args, **kwargs: P.kwargs) -> Result:
            start = time.perf_counter()
            # exception messages can quote SQL, so they are not attached to the span
            with _tracer.start_as_current_span(
                f"gatekeeper.{operation}", record_exception=False, set_status_on_exception=False
            ) as span:
                try:
                    res = await fn(*args, **kwargs)
                except BaseException as e:
                    span.set_status(trace.StatusCode.ERROR, type(e).__name__)
                    raise
                attrs = {
                    "gatekeeper.operation": operation,
                    "gatekeeper.verdict": res.verdict.value,
                    "gatekeeper.rule_id": res.rule_id or "",
                }
                span.set_attributes(attrs)
                _decisions.add(1, attrs)
                elapsed = (time.perf_counter() - start) * 1000
                _duration.record(elapsed, attrs)
                log.info(
                    "%s %s %s",
                    operation,
                    res.verdict.value,
                    res.rule_id or "",
                    extra={"fields": {**attrs, "gatekeeper.session_id": res.session_id, "duration_ms": round(elapsed, 3)}},
                )
                return res

        return run

    return wrap


class JsonFormatter(logging.Formatter):
    """One JSON object per line, with the trace id so a log line can be joined to its trace."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "time": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            **getattr(record, "fields", {}),
        }
        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            entry["trace_id"] = format(ctx.trace_id, "032x")
            entry["span_id"] = format(ctx.span_id, "016x")
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def setup() -> bool:
    """Configure exporters from the environment. Returns False when telemetry is not asked for.

    Console output goes to stderr because stdout carries the MCP protocol.
    """
    console = os.environ.get("GATEKEEPER_OTEL") == "console"
    if not console and not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return False
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import ConsoleMetricExporter, MetricExporter, PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter, SpanExporter

    spans: SpanExporter
    points: MetricExporter
    if console:
        spans, points = ConsoleSpanExporter(out=sys.stderr), ConsoleMetricExporter(out=sys.stderr)
    elif os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL") == "grpc":  # Azure Container Apps' agent is gRPC only
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter as GrpcMetrics
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter as GrpcSpans

        spans, points = GrpcSpans(), GrpcMetrics()
    else:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        spans, points = OTLPSpanExporter(), OTLPMetricExporter()
    resource = Resource.create({"service.name": os.environ.get("OTEL_SERVICE_NAME", "mcp-gatekeeper")})
    tracer_provider = TracerProvider(resource=resource)
    tracer_provider.add_span_processor(BatchSpanProcessor(spans))
    trace.set_tracer_provider(tracer_provider)
    if os.environ.get("OTEL_METRICS_EXPORTER") != "none":  # some backends (Application Insights via ACA) take none
        metrics.set_meter_provider(MeterProvider(resource=resource, metric_readers=[PeriodicExportingMetricReader(points)]))
    return True

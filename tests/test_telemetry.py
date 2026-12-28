"""Telemetry carries the verdict and never carries SQL text."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator

import pytest
from conftest import mcp_client
from opentelemetry import metrics, trace
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from mcp_gatekeeper import Settings, server
from mcp_gatekeeper.telemetry import JsonFormatter, setup

SPANS = InMemorySpanExporter()
READER = InMemoryMetricReader()
MARKER = "marker_5d1c"  # appears only inside the SQL text


@pytest.fixture(scope="session")
def providers() -> None:
    # OpenTelemetry providers can be set only once in a process
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(SPANS))
    trace.set_tracer_provider(tracer_provider)
    metrics.set_meter_provider(MeterProvider(metric_readers=[READER]))


@pytest.fixture
def spans(providers: None) -> Iterator[InMemorySpanExporter]:
    SPANS.clear()
    yield SPANS


async def test_spans_metrics_and_logs_carry_the_verdict_not_the_sql(
    spans: InMemorySpanExporter, settings: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="mcp_gatekeeper.decision")
    async with mcp_client(settings, monkeypatch) as client:
        sid = (await client.call_tool("begin_session", {})).structured_content["session_id"]
        sql = f"DROP TABLE accounts /* {MARKER} */"
        await client.call_tool("execute_sql", {"session_id": sid, "sql": sql})

    finished = spans.get_finished_spans()
    decision = next(s for s in finished if s.name == "gatekeeper.execute_sql")
    assert decision.attributes is not None
    assert decision.attributes["gatekeeper.verdict"] == "POLICY_BLOCKED"
    assert decision.attributes["gatekeeper.rule_id"] == "DDL_BLOCKED"
    # the MCP SDK's own request span is the parent, so one trace covers request and decision
    parent = next(s for s in finished if s.context.span_id == decision.parent.span_id)  # type: ignore[union-attr]
    assert "execute_sql" in parent.name

    data = READER.get_metrics_data()
    assert data is not None
    points = [
        point
        for resource in data.resource_metrics
        for scope in resource.scope_metrics
        for metric in scope.metrics
        if metric.name == "gatekeeper.decisions"
        for point in metric.data.data_points
    ]
    assert any((p.attributes or {})["gatekeeper.verdict"] == "POLICY_BLOCKED" for p in points)

    lines = [json.loads(JsonFormatter().format(r)) for r in caplog.records if r.name == "mcp_gatekeeper.decision"]
    assert any(line["gatekeeper.verdict"] == "POLICY_BLOCKED" for line in lines)

    exported = "".join(s.to_json() for s in finished) + json.dumps(lines) + data.to_json()
    assert MARKER not in exported and "DROP TABLE" not in exported


def test_setup_does_nothing_unless_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GATEKEEPER_OTEL", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    assert setup() is False


def test_server_applies_the_json_log_format(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEKEEPER_LOG_FORMAT", "json")
    root = logging.getLogger()
    before, level = root.handlers[:], root.level
    try:
        server.configure_logging()
        assert [type(h.formatter) for h in root.handlers] == [JsonFormatter]
    finally:
        root.handlers[:] = before
        root.setLevel(level)

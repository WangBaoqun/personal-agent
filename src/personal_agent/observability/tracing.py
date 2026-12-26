"""OpenTelemetry 本地 TracerProvider 初始化、导出切换与 W3C traceparent 透传。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.propagate import extract, inject
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SpanExporter

from personal_agent.observability.redaction import PIIRedactingSpanProcessor

_ACTIVE_PROVIDER: TracerProvider | None = None


@dataclass(slots=True)
class ObservabilityHandle:
    """持有当前应用实例配置的 TracerProvider 与生命周期关闭方法。"""

    provider: TracerProvider | None
    exporter_mode: str
    previous_provider: TracerProvider | None = None

    def shutdown(self) -> None:
        global _ACTIVE_PROVIDER
        if self.provider is not None:
            try:
                self.provider.force_flush()
            except Exception:
                pass
            try:
                self.provider.shutdown()
            except Exception:
                pass
        if _ACTIVE_PROVIDER is self.provider:
            _ACTIVE_PROVIDER = self.previous_provider


def _build_exporter(exporter_mode: str, otlp_endpoint: str) -> SpanExporter | None:
    mode = (exporter_mode or "none").strip().lower()
    if mode == "none":
        return None
    if mode == "console":
        return ConsoleSpanExporter()
    if mode == "otlp":
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        return OTLPSpanExporter(endpoint=otlp_endpoint)
    raise ValueError(f"Unsupported OTEL_EXPORTER mode: {exporter_mode!r} (expected console|otlp|none)")


def configure_observability(
    *,
    exporter_mode: str = "console",
    service_name: str = "personal-agent",
    otlp_endpoint: str = "http://127.0.0.1:4318/v1/traces",
    custom_exporter: SpanExporter | None = None,
) -> ObservabilityHandle:
    """初始化并激活带双层 PII 脱敏的 TracerProvider（支持测试注入自定义导出器）。"""
    global _ACTIVE_PROVIDER
    previous = _ACTIVE_PROVIDER

    exporter = custom_exporter if custom_exporter is not None else _build_exporter(exporter_mode, otlp_endpoint)
    if exporter is None:
        _ACTIVE_PROVIDER = None
        return ObservabilityHandle(
            provider=None,
            exporter_mode="none",
            previous_provider=previous,
        )

    resource = Resource.create({"service.name": service_name})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(PIIRedactingSpanProcessor(exporter))
    _ACTIVE_PROVIDER = provider
    return ObservabilityHandle(
        provider=provider,
        exporter_mode="custom" if custom_exporter is not None else exporter_mode.strip().lower(),
        previous_provider=previous,
    )


def get_tracer(name: str = "personal_agent") -> trace.Tracer:
    """获取当前活跃 Tracer；未配置导出器时自动回退到零开销 NoOp Tracer。"""
    if _ACTIVE_PROVIDER is not None:
        return _ACTIVE_PROVIDER.get_tracer(name)
    return trace.NoOpTracer()


def capture_trace_context() -> dict[str, str]:
    """提取当前活跃 Span 的 W3C traceparent / tracestate 字典，用于跨异步边界透传。"""
    carrier: dict[str, str] = {}
    inject(carrier)
    return {k: str(v) for k, v in carrier.items() if isinstance(v, str) and v}


def extract_trace_context(carrier: dict[str, Any] | None) -> Context | None:
    """将持久化的 W3C traceparent 字典还原为 OpenTelemetry Context。"""
    if not carrier or not isinstance(carrier, dict):
        return None
    normalized = {str(k): str(v) for k, v in carrier.items() if v}
    if "traceparent" not in normalized:
        return None
    return extract(normalized)

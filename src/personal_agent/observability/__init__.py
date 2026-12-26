"""OpenTelemetry 本地追踪与双层 PII 脱敏。"""

from personal_agent.observability.redaction import (
    PIIRedactingSpanProcessor,
    extract_email_domain,
    extract_url_domain,
    safe_tool_span_attributes,
    sanitize_error_message,
    sanitize_span_attributes,
    scrub_pii_text,
)
from personal_agent.observability.tracing import (
    ObservabilityHandle,
    capture_trace_context,
    configure_observability,
    extract_trace_context,
    get_tracer,
)

__all__ = [
    "ObservabilityHandle",
    "PIIRedactingSpanProcessor",
    "capture_trace_context",
    "configure_observability",
    "extract_email_domain",
    "extract_trace_context",
    "extract_url_domain",
    "get_tracer",
    "safe_tool_span_attributes",
    "sanitize_error_message",
    "sanitize_span_attributes",
    "scrub_pii_text",
]

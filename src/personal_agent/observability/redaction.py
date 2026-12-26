"""双层 OpenTelemetry PII 脱敏：入口白名单元数据提取 + 导出前全局 SpanProcessor 兜底清洗。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

from opentelemetry.context import Context
from opentelemetry.sdk.trace import Event as OTelEvent
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor
from opentelemetry.sdk.trace.export import SpanExporter
from opentelemetry.trace.status import Status

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#'\"]+)\?[^\s#'\"]+")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/]+=*")
_API_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b")

# 严格禁止直接出现在 Span 属性键中的敏感字段名片段（除非采用安全派生后缀）
_FORBIDDEN_KEY_TOKENS = frozenset(
    {
        "body",
        "subject",
        "content",
        "user_input",
        "prompt",
        "message",
        "args_json",
        "arguments",
        "result_json",
        "payload",
        "authorization",
        "cookie",
        "secret",
        "password",
        "notes",
        "raw_text",
        "html",
        "decision_note",
        "instruction",
        "final_answer",
        "recipient",
        "sender",
        "attendees",
        "title",
        "query",
    }
)

_SAFE_DERIVED_SUFFIXES = (
    "_id",
    "_length",
    "_count",
    "_domain",
    "_hash",
    "_chars",
    "_mode",
    "_status",
    "_level",
    "_class",
    "_ok",
    "_changed",
    "_used",
    "_tokens",
    "_seconds",
    "_type",
)


def extract_email_domain(email: str | None) -> str | None:
    """仅提取邮箱域名部分，绝不保留完整邮箱地址。"""
    if not email:
        return None
    cleaned = str(email).strip().lower()
    if "@" not in cleaned:
        return None
    _, _, domain = cleaned.partition("@")
    return domain or None


def extract_url_domain(url: str | None) -> str | None:
    """仅提取 URL 主机名（域名），剥离路径与 query 参数防止泄露敏感查询串。"""
    if not url:
        return None
    parsed = urlparse(str(url).strip())
    return parsed.hostname.lower() if parsed.hostname else None


def scrub_pii_text(text: str, *, max_len: int = 200) -> str:
    """清除任意文本中的邮箱、URL query 串、Bearer Token 与 API Key。"""
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", text)
    cleaned = _API_KEY_RE.sub("[REDACTED_KEY]", cleaned)
    cleaned = _URL_QUERY_RE.sub(r"\1?[REDACTED_QUERY]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return cleaned


def sanitize_error_message(msg: str | None) -> str:
    if not msg:
        return ""
    return scrub_pii_text(str(msg), max_len=160)


def _is_forbidden_key(key: str) -> bool:
    lower = key.strip().lower()
    leaf = lower.rsplit(".", 1)[-1]
    if leaf.endswith(_SAFE_DERIVED_SUFFIXES):
        return False
    if leaf in _FORBIDDEN_KEY_TOKENS:
        return True
    # 阻止显式携带完整 email / url / token 原文字段
    if leaf in {"email", "url", "target_url", "token", "api_key", "csrf_token", "args", "result"}:
        return True
    return any(tok in leaf for tok in ("password", "secret", "authorization", "cookie", "body", "subject"))


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return scrub_pii_text(value)
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (list, tuple)):
        sanitized_items = []
        for item in value:
            if isinstance(item, str):
                sanitized_items.append(scrub_pii_text(item))
            elif isinstance(item, (bool, int, float)):
                sanitized_items.append(item)
        return tuple(sanitized_items)
    return scrub_pii_text(str(value))


def sanitize_span_attributes(attrs: Mapping[str, Any] | None) -> dict[str, Any]:
    """过滤敏感属性键并清洗所有保留字符串值，用于导出前强制兜底净化。"""
    if not attrs:
        return {}
    out: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None or _is_forbidden_key(k):
            continue
        out[k] = _sanitize_value(v)
    return out


def safe_tool_span_attributes(
    tool_name: str,
    args: Mapping[str, Any] | None = None,
    *,
    action_class: str | None = None,
    risk_level: str | None = None,
    args_hash: str | None = None,
    result: Mapping[str, Any] | None = None,
    result_chars: int | None = None,
) -> dict[str, Any]:
    """入口白名单元数据提取器：仅记录 ID、长度、数量与域名，严禁邮件正文与敏感参数入 Span。"""
    attrs: dict[str, Any] = {"tool.name": tool_name}
    if action_class:
        attrs["tool.action_class"] = action_class
    if risk_level:
        attrs["tool.risk_level"] = risk_level
    if args_hash:
        attrs["tool.args_hash"] = args_hash

    if args:
        if args.get("email_id"):
            attrs["tool.email_id"] = str(args["email_id"])
        if args.get("thread_id"):
            attrs["tool.thread_id"] = str(args["thread_id"])
        if args.get("event_id"):
            attrs["tool.event_id"] = str(args["event_id"])
        if args.get("folder"):
            attrs["tool.folder"] = str(args["folder"])
        if args.get("recipient"):
            dom = extract_email_domain(str(args["recipient"]))
            if dom:
                attrs["tool.recipient_domain"] = dom
        if isinstance(args.get("attendees"), list):
            attrs["tool.attendee_count"] = len(args["attendees"])
        if isinstance(args.get("body"), str):
            attrs["tool.body_length"] = len(args["body"])
        if isinstance(args.get("subject"), str):
            attrs["tool.subject_length"] = len(args["subject"])
        if isinstance(args.get("content"), str):
            attrs["tool.content_length"] = len(args["content"])
        for url_key in ("url", "target_url"):
            if args.get(url_key):
                dom = extract_url_domain(str(args[url_key]))
                if dom:
                    attrs["tool.url_domain"] = dom
                break

    if result:
        if "ok" in result:
            attrs["tool.result_ok"] = bool(result["ok"])
        if result.get("email_id"):
            attrs["tool.result_email_id"] = str(result["email_id"])
        if result.get("event_id"):
            attrs["tool.result_event_id"] = str(result["event_id"])
        if "changed" in result:
            attrs["tool.result_changed"] = bool(result["changed"])
        if "count" in result and isinstance(result["count"], int):
            attrs["tool.result_count"] = int(result["count"])
    if result_chars is not None:
        attrs["tool.result_chars"] = int(result_chars)

    return sanitize_span_attributes(attrs)


def _redact_readable_span(span: ReadableSpan) -> ReadableSpan:
    """基于原始 ReadableSpan 构造一份经过 PII 净化的不可变副本。"""
    clean_attrs = sanitize_span_attributes(span.attributes)
    clean_events = tuple(
        OTelEvent(
            name=ev.name,
            attributes=sanitize_span_attributes(ev.attributes),
            timestamp=ev.timestamp,
        )
        for ev in (span.events or ())
    )
    clean_desc = (
        sanitize_error_message(span.status.description)
        if span.status and span.status.description
        else None
    )
    clean_status = Status(
        status_code=span.status.status_code,
        description=clean_desc,
    )
    return ReadableSpan(
        name=span.name,
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=clean_attrs,
        events=clean_events,
        links=span.links,
        kind=span.kind,
        status=clean_status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class PIIRedactingSpanProcessor(SpanProcessor):
    """全局导出前 PII 净化处理器：在任何 Span 交给导出器前强制剥离敏感属性与文本。"""

    def __init__(self, exporter: SpanExporter) -> None:
        self._exporter = exporter
        self._shutdown = False

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        return None

    def on_end(self, span: ReadableSpan) -> None:
        if self._shutdown:
            return
        if not span.context or not span.context.trace_flags.sampled:
            return
        sanitized = _redact_readable_span(span)
        self._exporter.export((sanitized,))

    def shutdown(self) -> None:
        if self._shutdown:
            return
        self._shutdown = True
        self._exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return bool(self._exporter.force_flush(timeout_millis))

"""工具注册表、对账协议与 V1 确定性输出截断。"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import dataclass
from enum import StrEnum
from html import unescape
from typing import Any

from personal_agent.db.models import ActionClass, RiskLevel, RunRecord, canonical_json, sha256_hex
from personal_agent.tools.policy import PolicyContext, RiskAssessment

CURRENT_RUN_CONTEXT: ContextVar[RunRecord | None] = ContextVar(
    "CURRENT_RUN_CONTEXT",
    default=None,
)

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"[ \t]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")


class ReconcileMode(StrEnum):
    NONE = "NONE"          # 只读或天然幂等，崩溃后可安全直接重试
    VERIFY = "VERIFY"      # 崩溃后支持只读 verify(idempotency_key) 对账
    MANUAL = "MANUAL"      # 外部写操作无法自动核验（如原生 SMTP），需升级给人工确认


class ReconcileOutcome(StrEnum):
    ALREADY_COMMITTED = "ALREADY_COMMITTED"
    NOT_EXECUTED = "NOT_EXECUTED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class ReconcileResult:
    outcome: ReconcileOutcome
    result: dict[str, Any] | None = None
    reason: str = ""


@dataclass(frozen=True, slots=True)
class TimerSuspendRequest:
    """由 set_timer 返回给 ToolMiddleware 的原子挂起请求。"""

    wake_at: str
    instruction: str
    on_committed: Callable[[], None] | None = None


@dataclass(frozen=True, slots=True)
class ToolExecutionResult:
    raw_result: dict[str, Any]
    is_untrusted_source: bool = False
    timer_suspend: TimerSuspendRequest | None = None


ToolHandler = Callable[[dict[str, Any], str], Awaitable[ToolExecutionResult]]
ToolVerifier = Callable[[str], Awaitable[ReconcileResult]]
RiskAssessor = Callable[[dict[str, Any], PolicyContext], RiskAssessment]
PreconditionBuilder = Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]]
PreconditionChecker = Callable[[dict[str, Any], dict[str, Any]], Awaitable[tuple[bool, str]]]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    parameters_schema: dict[str, Any]
    action_class: ActionClass
    risk_level: RiskLevel
    reconcile_mode: ReconcileMode
    handler: ToolHandler
    verifier: ToolVerifier | None = None
    is_untrusted_source: bool = False
    assessor: RiskAssessor | None = None
    precondition_builder: PreconditionBuilder | None = None
    precondition_checker: PreconditionChecker | None = None

    def to_openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema,
            },
        }


def strip_html(text: str) -> str:
    """V1 上下文护栏使用的确定性 HTML 转纯文本清洗函数。"""
    no_tags = _HTML_TAG_RE.sub(" ", text)
    plain = unescape(no_tags)
    plain = _WHITESPACE_RE.sub(" ", plain)
    plain = _MULTI_NEWLINE_RE.sub("\n\n", plain)
    return plain.strip()


def sanitize_and_truncate(raw_result: dict[str, Any], max_chars: int = 4000) -> str:
    """清洗 HTML 字段并对工具输出施加硬字符上限。"""

    def _clean(value: Any) -> Any:
        if isinstance(value, str):
            return strip_html(value) if ("<" in value and ">" in value) else value
        if isinstance(value, list):
            return [_clean(v) for v in value]
        if isinstance(value, dict):
            return {k: _clean(v) for k, v in value.items()}
        return value

    cleaned = _clean(raw_result)
    serialized = canonical_json(cleaned)
    if len(serialized) <= max_chars:
        return serialized
    omitted = len(serialized) - max_chars
    return f"{serialized[:max_chars]}... [TRUNCATED: {omitted} chars omitted; full payload stored in tool_invocations]"


class ToolRegistry:
    """向 Control Loop 暴露的工具集中注册表。"""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise ValueError(f"Tool already registered: {spec.name}")
        if spec.reconcile_mode == ReconcileMode.VERIFY and spec.verifier is None:
            raise ValueError(f"Tool {spec.name} uses ReconcileMode.VERIFY but has no verifier")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def openai_schemas(self) -> list[dict[str, Any]]:
        return [self._tools[name].to_openai_tool() for name in sorted(self._tools)]

    def schema_hash(self) -> str:
        return sha256_hex(canonical_json(self.openai_schemas()))

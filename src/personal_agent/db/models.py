"""Personal Agent V1.1 的强类型领域模型与枚举定义。"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]{}，。；！？、]+")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
_TRAILING_PUNCT = ".,;:!?)]}'\"，。；！？、"


def extract_trusted_literals(user_input: str) -> list[str]:
    """确定性提取用户输入中显式提及的邮箱、URL 与域名（小写去重并排序）。"""
    literals: set[str] = set()

    for match in _EMAIL_RE.findall(user_input):
        email = match.lower()
        literals.add(email)
        _, _, domain = email.partition("@")
        if domain:
            literals.add(domain)

    for raw_url in _URL_RE.findall(user_input):
        cleaned = raw_url.rstrip(_TRAILING_PUNCT)
        if not cleaned:
            continue
        literals.add(cleaned)
        parsed = urlparse(cleaned)
        if parsed.hostname:
            literals.add(parsed.hostname.lower())

    for dom in _DOMAIN_RE.findall(user_input):
        literals.add(dom.lower())

    return sorted(literals)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def make_step_id(turn_index: int, tool_call_id: str) -> str:
    return f"{turn_index}:{tool_call_id}"


def make_idempotency_key(run_id: str, step_id: str) -> str:
    return sha256_hex(f"{run_id}:{step_id}")


class RunStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    WAITING_TIMER = "WAITING_TIMER"
    NEEDS_HUMAN_RECONCILE = "NEEDS_HUMAN_RECONCILE"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class TriggerType(StrEnum):
    USER = "USER"
    SCHEDULE = "SCHEDULE"
    TIMER = "TIMER"


class TaintLevel(StrEnum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class EventType(StrEnum):
    RUN_CREATED = "RUN_CREATED"
    RUN_STARTED = "RUN_STARTED"
    LLM_STARTED = "LLM_STARTED"
    LLM_RESPONDED = "LLM_RESPONDED"
    LLM_FAILED = "LLM_FAILED"
    TOOL_STARTED = "TOOL_STARTED"
    TOOL_SUCCEEDED = "TOOL_SUCCEEDED"
    TOOL_FAILED = "TOOL_FAILED"
    TOOL_VERIFIED = "TOOL_VERIFIED"
    TOOL_RECONCILE_UNKNOWN = "TOOL_RECONCILE_UNKNOWN"
    TAINT_ELEVATED = "TAINT_ELEVATED"
    APPROVAL_REQUESTED = "APPROVAL_REQUESTED"
    APPROVAL_DECIDED = "APPROVAL_DECIDED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    TIMER_SET = "TIMER_SET"
    TIMER_FIRED = "TIMER_FIRED"
    RUN_SUSPENDED = "RUN_SUSPENDED"
    RUN_RESUMED = "RUN_RESUMED"
    RUN_COMPLETED = "RUN_COMPLETED"
    RUN_FAILED = "RUN_FAILED"
    RUN_CANCELLED = "RUN_CANCELLED"


class InvocationStatus(StrEnum):
    STARTED = "STARTED"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ActionClass(StrEnum):
    READ_INTERNAL = "READ_INTERNAL"
    READ_EXTERNAL_EGRESS = "READ_EXTERNAL_EGRESS"
    WRITE_LOCAL_REVERSIBLE = "WRITE_LOCAL_REVERSIBLE"
    WRITE_EXTERNAL_IRREVERSIBLE = "WRITE_EXTERNAL_IRREVERSIBLE"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class TrustGroup(StrEnum):
    SELF = "SELF"
    TRUSTED_CONTACT = "TRUSTED_CONTACT"
    EXTERNAL = "EXTERNAL"


class PolicyMode(StrEnum):
    NONE = "NONE"
    COARSE_RUN_TAINT = "COARSE_RUN_TAINT"
    V1_1_SINK_PROVENANCE = "V1_1_SINK_PROVENANCE"


class PolicyAction(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_POLICY = "ALLOW_WITH_POLICY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class ScheduleKind(StrEnum):
    WATCH_PAGE = "WATCH_PAGE"
    CRON_TASK = "CRON_TASK"
    RUN_TIMER = "RUN_TIMER"


class MemoryTier(StrEnum):
    TRUSTED_USER_FACT = "TRUSTED_USER_FACT"
    UNTRUSTED_EXTERNAL_NOTE = "UNTRUSTED_EXTERNAL_NOTE"


class MemoryScope(StrEnum):
    USER = "USER"
    ENTITY = "ENTITY"
    TASK = "TASK"


@dataclass(frozen=True, slots=True)
class ConfigSnapshot:
    base_url: str
    model: str
    temperature: float
    prompt_version: str
    tool_schema_hash: str

    def to_json(self) -> str:
        return canonical_json(
            {
                "base_url": self.base_url,
                "model": self.model,
                "temperature": self.temperature,
                "prompt_version": self.prompt_version,
                "tool_schema_hash": self.tool_schema_hash,
            }
        )

    @classmethod
    def from_json(cls, raw: str) -> "ConfigSnapshot":
        data = json.loads(raw)
        return cls(
            base_url=data["base_url"],
            model=data["model"],
            temperature=float(data["temperature"]),
            prompt_version=data["prompt_version"],
            tool_schema_hash=data["tool_schema_hash"],
        )


@dataclass(slots=True)
class RunRecord:
    id: str
    user_input: str
    status: RunStatus
    trigger_type: TriggerType
    trigger_id: str | None
    taint_level: TaintLevel
    trusted_literals: list[str]
    config_snapshot: ConfigSnapshot
    lease_owner: str | None
    lease_expires_at: str | None
    cancel_requested: bool
    token_used: int
    max_tokens: int
    step_count: int
    max_steps: int
    approval_count: int
    max_approvals: int
    error_message: str | None
    created_at: str
    updated_at: str


@dataclass(slots=True)
class EventRecord:
    id: int
    run_id: str
    seq: int
    turn_index: int | None
    step_id: str | None
    event_type: EventType
    payload: dict[str, Any]
    idempotency_key: str | None
    created_at: str


@dataclass(slots=True)
class ToolInvocationRecord:
    idempotency_key: str
    run_id: str
    turn_index: int
    tool_call_id: str
    step_id: str
    tool_name: str
    args: dict[str, Any]
    args_hash: str
    action_class: ActionClass
    risk_level: RiskLevel
    status: InvocationStatus
    result: dict[str, Any] | None = None
    truncated_result_text: str | None = None
    error_message: str | None = None
    attempt_count: int = 0
    created_at: str = ""
    updated_at: str = ""


@dataclass(slots=True)
class ApprovalRecord:
    id: str
    run_id: str
    step_id: str
    idempotency_key: str
    tool_name: str
    args: dict[str, Any]
    args_hash: str
    risk_level: RiskLevel
    risk_reason: str
    precondition: dict[str, Any] | None
    status: ApprovalStatus
    expires_at: str
    decided_by: str | None = None
    decision_note: str | None = None
    decided_at: str | None = None
    created_at: str = ""


@dataclass(slots=True)
class ScheduleRecord:
    id: str
    kind: ScheduleKind
    target_run_id: str | None
    instruction: str
    target_url: str | None
    interval_seconds: int | None
    next_run_at: str
    creator_trust: TaintLevel
    last_dedup_key: str | None
    enabled: bool
    created_at: str
    updated_at: str


@dataclass(slots=True)
class MemoryRecord:
    id: str
    tier: MemoryTier
    scope: MemoryScope
    content: str
    source_trust: TaintLevel
    source_run_id: str
    verified_by_user: bool
    created_at: str


@dataclass(slots=True)
class ToolCallSpec:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(slots=True)
class LLMResponse:
    content: str | None
    tool_calls: list[ToolCallSpec] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    raw_model: str = ""

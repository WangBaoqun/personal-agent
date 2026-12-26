"""Personal Agent V1.1 的强类型领域模型与枚举定义。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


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

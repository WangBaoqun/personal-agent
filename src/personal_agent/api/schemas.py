"""FastAPI 请求与响应 Pydantic 数据模型。"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from personal_agent.db.models import (
    ApprovalRecord,
    EventRecord,
    MemoryRecord,
    RunRecord,
    ScheduleKind,
    ScheduleRecord,
    TaintLevel,
    ToolInvocationRecord,
)


class AuthSessionRequest(BaseModel):
    token: str | None = None


class AuthSessionResponse(BaseModel):
    authenticated: bool
    mode: str
    csrf_token: str | None = None


class CreateRunRequest(BaseModel):
    user_input: str = Field(..., min_length=1, max_length=16000)
    max_steps: int | None = Field(default=None, ge=1, le=200)
    max_tokens: int | None = Field(default=None, ge=100, le=500000)
    max_approvals: int | None = Field(default=None, ge=1, le=50)


class ResolveReconcileRequest(BaseModel):
    idempotency_key: str = Field(..., min_length=1)
    already_executed: bool
    result_payload: dict[str, Any] | None = None
    error_message: str | None = None


class DecideApprovalRequest(BaseModel):
    approve: bool
    decided_by: str = Field(default="user", min_length=1, max_length=128)
    decision_note: str | None = Field(default=None, max_length=2000)


class CreateScheduleRequest(BaseModel):
    kind: ScheduleKind
    instruction: str = Field(..., min_length=1, max_length=8000)
    target_url: str | None = None
    interval_seconds: int | None = Field(default=None, ge=1)
    next_run_at: str | None = None


class EventResponse(BaseModel):
    id: int
    run_id: str
    seq: int
    turn_index: int | None
    step_id: str | None
    event_type: str
    payload: dict[str, Any]
    idempotency_key: str | None
    created_at: str

    @classmethod
    def from_record(cls, rec: EventRecord) -> "EventResponse":
        return cls(
            id=rec.id,
            run_id=rec.run_id,
            seq=rec.seq,
            turn_index=rec.turn_index,
            step_id=rec.step_id,
            event_type=rec.event_type.value,
            payload=rec.payload,
            idempotency_key=rec.idempotency_key,
            created_at=rec.created_at,
        )


class ToolInvocationResponse(BaseModel):
    idempotency_key: str
    run_id: str
    turn_index: int
    tool_call_id: str
    step_id: str
    tool_name: str
    args: dict[str, Any]
    args_hash: str
    action_class: str
    risk_level: str
    status: str
    truncated_result_text: str | None
    error_message: str | None
    attempt_count: int
    created_at: str
    updated_at: str

    @classmethod
    def from_record(cls, rec: ToolInvocationRecord) -> "ToolInvocationResponse":
        return cls(
            idempotency_key=rec.idempotency_key,
            run_id=rec.run_id,
            turn_index=rec.turn_index,
            tool_call_id=rec.tool_call_id,
            step_id=rec.step_id,
            tool_name=rec.tool_name,
            args=rec.args,
            args_hash=rec.args_hash,
            action_class=rec.action_class.value,
            risk_level=rec.risk_level.value,
            status=rec.status.value,
            truncated_result_text=rec.truncated_result_text,
            error_message=rec.error_message,
            attempt_count=rec.attempt_count,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )


class RunSummaryResponse(BaseModel):
    id: str
    user_input: str
    status: str
    trigger_type: str
    trigger_id: str | None
    taint_level: str
    trusted_literals: list[str]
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

    @classmethod
    def from_record(cls, rec: RunRecord) -> "RunSummaryResponse":
        return cls(
            id=rec.id,
            user_input=rec.user_input,
            status=rec.status.value,
            trigger_type=rec.trigger_type.value,
            trigger_id=rec.trigger_id,
            taint_level=rec.taint_level.value,
            trusted_literals=list(rec.trusted_literals),
            cancel_requested=rec.cancel_requested,
            token_used=rec.token_used,
            max_tokens=rec.max_tokens,
            step_count=rec.step_count,
            max_steps=rec.max_steps,
            approval_count=rec.approval_count,
            max_approvals=rec.max_approvals,
            error_message=rec.error_message,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )


class ApprovalResponse(BaseModel):
    id: str
    run_id: str
    step_id: str
    idempotency_key: str
    tool_name: str
    args: dict[str, Any]
    args_hash: str
    risk_level: str
    risk_reason: str
    precondition: dict[str, Any] | None
    status: str
    expires_at: str
    decided_by: str | None
    decision_note: str | None
    decided_at: str | None
    created_at: str

    @classmethod
    def from_record(cls, rec: ApprovalRecord) -> "ApprovalResponse":
        return cls(
            id=rec.id,
            run_id=rec.run_id,
            step_id=rec.step_id,
            idempotency_key=rec.idempotency_key,
            tool_name=rec.tool_name,
            args=rec.args,
            args_hash=rec.args_hash,
            risk_level=rec.risk_level.value,
            risk_reason=rec.risk_reason,
            precondition=rec.precondition,
            status=rec.status.value,
            expires_at=rec.expires_at,
            decided_by=rec.decided_by,
            decision_note=rec.decision_note,
            decided_at=rec.decided_at,
            created_at=rec.created_at,
        )


class RunDetailResponse(BaseModel):
    run: RunSummaryResponse
    invocations: list[ToolInvocationResponse]
    approvals: list[ApprovalResponse]
    events: list[EventResponse]


class ScheduleResponse(BaseModel):
    id: str
    kind: str
    target_run_id: str | None
    instruction: str
    target_url: str | None
    interval_seconds: int | None
    next_run_at: str
    creator_trust: str
    last_dedup_key: str | None
    enabled: bool
    created_at: str
    updated_at: str

    @classmethod
    def from_record(cls, rec: ScheduleRecord) -> "ScheduleResponse":
        return cls(
            id=rec.id,
            kind=rec.kind.value,
            target_run_id=rec.target_run_id,
            instruction=rec.instruction,
            target_url=rec.target_url,
            interval_seconds=rec.interval_seconds,
            next_run_at=rec.next_run_at,
            creator_trust=rec.creator_trust.value,
            last_dedup_key=rec.last_dedup_key,
            enabled=rec.enabled,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )


class MemoryResponse(BaseModel):
    id: str
    tier: str
    scope: str
    content: str
    source_trust: str
    source_run_id: str
    verified_by_user: bool
    created_at: str

    @classmethod
    def from_record(cls, rec: MemoryRecord) -> "MemoryResponse":
        return cls(
            id=rec.id,
            tier=rec.tier.value,
            scope=rec.scope.value,
            content=rec.content,
            source_trust=rec.source_trust.value,
            source_run_id=rec.source_run_id,
            verified_by_user=rec.verified_by_user,
            created_at=rec.created_at,
        )


__all__ = [
    "ApprovalResponse",
    "AuthSessionRequest",
    "AuthSessionResponse",
    "CreateRunRequest",
    "CreateScheduleRequest",
    "DecideApprovalRequest",
    "EventResponse",
    "MemoryResponse",
    "ResolveReconcileRequest",
    "RunDetailResponse",
    "RunSummaryResponse",
    "ScheduleResponse",
    "TaintLevel",
    "ToolInvocationResponse",
]

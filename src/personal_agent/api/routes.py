"""FastAPI REST 与 SSE 路由定义。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse

from personal_agent.api.auth import AuthIdentity
from personal_agent.api.schemas import (
    ApprovalResponse,
    AuthSessionRequest,
    AuthSessionResponse,
    CreateRunRequest,
    CreateScheduleRequest,
    DecideApprovalRequest,
    EventResponse,
    MemoryResponse,
    ResolveReconcileRequest,
    RunDetailResponse,
    RunSummaryResponse,
    ScheduleResponse,
    ToolInvocationResponse,
)
from personal_agent.api.sse import stream_run_events
from personal_agent.db.models import (
    ApprovalStatus,
    MemoryTier,
    RunStatus,
    ScheduleKind,
    TaintLevel,
)
from personal_agent.observability import capture_trace_context

if TYPE_CHECKING:
    from personal_agent.api.app import AppRuntime


def _get_runtime(request: Request) -> AppRuntime:
    runtime: AppRuntime | None = getattr(request.app.state, "runtime", None)
    if runtime is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Application runtime is not initialized",
        )
    return runtime


def _require_read(request: Request) -> AuthIdentity:
    return _get_runtime(request).auth_manager.require_read_auth(request)


def _require_write(request: Request) -> AuthIdentity:
    return _get_runtime(request).auth_manager.require_write_auth(request)


def build_api_router() -> APIRouter:
    router = APIRouter(prefix="/api")

    # ------------------------------------------------------------------
    # 健康检查与会话认证
    # ------------------------------------------------------------------
    @router.get("/health")
    async def health(runtime: AppRuntime = Depends(_get_runtime)) -> dict[str, Any]:
        return {
            "status": "ok",
            "background_workers_enabled": not runtime.disable_background_workers,
            "policy_mode": runtime.policy_mode.value,
            "mcp_active_pids": runtime.mcp_manager.active_pids(),
        }

    @router.get("/auth/session", response_model=AuthSessionResponse)
    async def get_auth_session(
        request: Request,
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> AuthSessionResponse:
        identity = runtime.auth_manager.inspect_request(request)
        if identity is None:
            return AuthSessionResponse(authenticated=False, mode="none", csrf_token=None)
        return AuthSessionResponse(
            authenticated=True,
            mode=identity.mode,
            csrf_token=identity.csrf_token,
        )

    @router.post("/auth/session", response_model=AuthSessionResponse)
    async def create_auth_session(
        request: Request,
        response: Response,
        body: AuthSessionRequest | None = None,
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> AuthSessionResponse:
        provided = body.token if body is not None else None
        runtime.auth_manager.authenticate_login(request, provided)
        _sid, csrf_token = runtime.auth_manager.create_session(response)
        return AuthSessionResponse(
            authenticated=True,
            mode="cookie",
            csrf_token=csrf_token,
        )

    @router.delete("/auth/session")
    async def delete_auth_session(
        response: Response,
        identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> dict[str, bool]:
        runtime.auth_manager.revoke_session(identity.session_id, response)
        return {"authenticated": False}

    # ------------------------------------------------------------------
    # Runs 管理、人工对账与混合模式 SSE 事件流
    # ------------------------------------------------------------------
    @router.post("/runs", response_model=RunSummaryResponse, status_code=status.HTTP_201_CREATED)
    async def create_run(
        body: CreateRunRequest,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> RunSummaryResponse:
        trace_ctx = capture_trace_context()
        run = await runtime.runtime_store.create_run(
            user_input=body.user_input,
            config_snapshot=runtime.make_config_snapshot(),
            max_steps=body.max_steps or runtime.settings.default_max_steps,
            max_tokens=body.max_tokens or runtime.settings.default_max_tokens,
            max_approvals=body.max_approvals or runtime.settings.default_max_approvals,
            trace_context=trace_ctx or None,
        )
        runtime.worker.notify()
        return RunSummaryResponse.from_record(run)

    @router.get("/runs", response_model=list[RunSummaryResponse])
    async def list_runs(
        run_status: RunStatus | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> list[RunSummaryResponse]:
        runs = await runtime.runtime_store.list_runs(
            status=run_status,
            limit=limit,
            offset=offset,
        )
        return [RunSummaryResponse.from_record(r) for r in runs]

    @router.get("/runs/{run_id}", response_model=RunDetailResponse)
    async def get_run_detail(
        run_id: str,
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> RunDetailResponse:
        run = await runtime.runtime_store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
        invocations = await runtime.runtime_store.list_tool_invocations(run_id)
        approvals = await runtime.runtime_store.list_approvals(run_id=run_id)
        events = await runtime.runtime_store.list_events(run_id)
        return RunDetailResponse(
            run=RunSummaryResponse.from_record(run),
            invocations=[ToolInvocationResponse.from_record(i) for i in invocations],
            approvals=[ApprovalResponse.from_record(a) for a in approvals],
            events=[EventResponse.from_record(e) for e in events],
        )

    @router.get("/runs/{run_id}/events")
    async def stream_events(
        run_id: str,
        request: Request,
        after_seq: int = Query(default=0, ge=0),
        close_on_terminal: bool = Query(default=True),
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> StreamingResponse:
        run = await runtime.runtime_store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")

        cursor = after_seq
        last_event_id = request.headers.get("last-event-id")
        if last_event_id is not None and last_event_id.strip() != "":
            try:
                cursor = max(0, int(last_event_id.strip()))
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid Last-Event-ID header",
                ) from exc

        gen = stream_run_events(
            request=request,
            store=runtime.runtime_store,
            broadcaster=runtime.broadcaster,
            run_id=run_id,
            after_seq=cursor,
            poll_interval_seconds=runtime.settings.sse_poll_interval_seconds,
            heartbeat_interval_seconds=runtime.settings.sse_heartbeat_interval_seconds,
            close_on_terminal=close_on_terminal,
        )
        return StreamingResponse(
            gen,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @router.post("/runs/{run_id}/cancel", response_model=RunSummaryResponse)
    async def cancel_run(
        run_id: str,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> RunSummaryResponse:
        ok = await runtime.runtime_store.request_cancel(run_id)
        if not ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
        runtime.worker.notify()
        run = await runtime.runtime_store.get_run(run_id)
        assert run is not None
        return RunSummaryResponse.from_record(run)

    @router.post("/runs/{run_id}/reconcile", response_model=RunSummaryResponse)
    async def resolve_run_reconcile(
        run_id: str,
        body: ResolveReconcileRequest,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> RunSummaryResponse:
        try:
            await runtime.runtime_store.resolve_human_reconcile(
                run_id,
                body.idempotency_key,
                already_executed=body.already_executed,
                result_payload=body.result_payload,
                error_message=body.error_message,
            )
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

        runtime.worker.notify()
        run = await runtime.runtime_store.get_run(run_id)
        assert run is not None
        return RunSummaryResponse.from_record(run)

    # ------------------------------------------------------------------
    # Approvals 人工审批（原子 CAS + 即时唤醒 Worker）
    # ------------------------------------------------------------------
    @router.get("/approvals", response_model=list[ApprovalResponse])
    async def list_approvals(
        appr_status: ApprovalStatus | None = Query(default=None, alias="status"),
        run_id: str | None = Query(default=None),
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> list[ApprovalResponse]:
        items = await runtime.runtime_store.list_approvals(status=appr_status, run_id=run_id)
        return [ApprovalResponse.from_record(a) for a in items]

    @router.get("/approvals/{approval_id}", response_model=ApprovalResponse)
    async def get_approval(
        approval_id: str,
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> ApprovalResponse:
        item = await runtime.runtime_store.get_approval(approval_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
        return ApprovalResponse.from_record(item)

    @router.post("/approvals/{approval_id}/decide", response_model=ApprovalResponse)
    async def decide_approval(
        approval_id: str,
        body: DecideApprovalRequest,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> ApprovalResponse:
        decided = await runtime.runtime_store.decide_approval(
            approval_id,
            approve=body.approve,
            decided_by=body.decided_by,
            decision_note=body.decision_note,
        )
        if decided is None:
            existing = await runtime.runtime_store.get_approval(approval_id)
            if existing is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Approval not found",
                )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval '{approval_id}' cannot be decided (status={existing.status.value}, expires_at={existing.expires_at})",
            )
        runtime.worker.notify()
        return ApprovalResponse.from_record(decided)

    # ------------------------------------------------------------------
    # Schedules 跨天调度管理与手动 tick
    # ------------------------------------------------------------------
    @router.get("/schedules", response_model=list[ScheduleResponse])
    async def list_schedules(
        enabled_only: bool = Query(default=False),
        kind: ScheduleKind | None = Query(default=None),
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> list[ScheduleResponse]:
        items = await runtime.runtime_store.list_schedules(
            enabled_only=enabled_only,
            kind=kind,
        )
        return [ScheduleResponse.from_record(s) for s in items]

    @router.post(
        "/schedules",
        response_model=ScheduleResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_schedule(
        body: CreateScheduleRequest,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> ScheduleResponse:
        if body.kind == ScheduleKind.RUN_TIMER:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="RUN_TIMER schedules can only be created by set_timer within a Run",
            )
        if body.next_run_at:
            try:
                next_run_iso = datetime.fromisoformat(body.next_run_at).isoformat()
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid ISO-8601 next_run_at timestamp",
                ) from exc
        else:
            delay = body.interval_seconds if body.interval_seconds is not None else 60
            next_run_iso = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()

        sched = await runtime.runtime_store.create_schedule(
            kind=body.kind,
            instruction=body.instruction,
            next_run_at=next_run_iso,
            creator_trust=TaintLevel.TRUSTED,
            target_url=body.target_url,
            interval_seconds=body.interval_seconds,
        )
        runtime.scheduler.notify()
        return ScheduleResponse.from_record(sched)

    @router.post("/schedules/{schedule_id}/disable")
    async def disable_schedule(
        schedule_id: str,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> dict[str, Any]:
        ok = await runtime.runtime_store.disable_schedule(schedule_id)
        if not ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
        return {"id": schedule_id, "enabled": False}

    @router.post("/schedules/tick")
    async def trigger_scheduler_tick(
        now_iso: str | None = Query(default=None),
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> dict[str, Any]:
        trace_ctx = capture_trace_context()
        return await runtime.scheduler.tick(
            now_iso=now_iso,
            trace_context=trace_ctx or None,
        )

    # ------------------------------------------------------------------
    # Memories 分层记忆查询与显式人工晋升（Declassification）
    # ------------------------------------------------------------------
    @router.get("/memories", response_model=list[MemoryResponse])
    async def list_memories(
        tier: MemoryTier | None = Query(default=None),
        _identity: AuthIdentity = Depends(_require_read),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> list[MemoryResponse]:
        items = await runtime.runtime_store.list_memories(tier=tier)
        return [MemoryResponse.from_record(m) for m in items]

    @router.post("/memories/{memory_id}/promote", response_model=MemoryResponse)
    async def promote_memory(
        memory_id: str,
        _identity: AuthIdentity = Depends(_require_write),
        runtime: AppRuntime = Depends(_get_runtime),
    ) -> MemoryResponse:
        promoted = await runtime.runtime_store.verify_and_promote_memory(memory_id)
        if promoted is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Memory not found")
        return MemoryResponse.from_record(promoted)

    return router

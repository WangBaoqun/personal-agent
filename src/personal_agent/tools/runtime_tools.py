"""运行时内置工具：Durable Timer（set_timer）、跨天定时调度（create_schedule）与分层隔离记忆。"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from personal_agent.db.models import (
    ActionClass,
    MemoryScope,
    MemoryTier,
    RiskLevel,
    ScheduleKind,
    TaintLevel,
)
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.tools.policy import assess_create_schedule
from personal_agent.tools.registry import (
    CURRENT_RUN_CONTEXT,
    ReconcileMode,
    TimerSuspendRequest,
    ToolExecutionResult,
    ToolRegistry,
    ToolSpec,
)


def register_runtime_tools(
    registry: ToolRegistry,
    store: RuntimeStore,
    *,
    on_schedule_changed: Callable[[], None] | None = None,
) -> None:
    """注册受 ToolMiddleware 污点上下文严格约束的调度与分层记忆工具。"""

    def _require_run():
        run = CURRENT_RUN_CONTEXT.get()
        if run is None:
            raise RuntimeError("Runtime tool invoked outside ToolMiddleware CURRENT_RUN_CONTEXT")
        return run

    async def _set_timer(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        _require_run()
        instruction = str(args["instruction"]).strip()
        if not instruction:
            raise ValueError("Timer instruction must not be empty")

        wake_at = args.get("wake_at")
        if wake_at:
            wake_at_iso = datetime.fromisoformat(str(wake_at)).isoformat()
        else:
            delay_seconds = float(args.get("delay_seconds", 60))
            if delay_seconds < 0:
                raise ValueError("delay_seconds must be non-negative")
            wake_at_iso = (
                datetime.now(timezone.utc) + timedelta(seconds=delay_seconds)
            ).isoformat()

        return ToolExecutionResult(
            raw_result={
                "ok": True,
                "status": "TIMER_SCHEDULED",
                "wake_at": wake_at_iso,
                "instruction": instruction,
            },
            is_untrusted_source=False,
            timer_suspend=TimerSuspendRequest(
                wake_at=wake_at_iso,
                instruction=instruction,
                on_committed=on_schedule_changed,
            ),
        )

    async def _create_schedule(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        run = _require_run()
        kind = ScheduleKind(str(args["kind"]))
        if kind == ScheduleKind.RUN_TIMER:
            raise ValueError("Use set_timer to register a RUN_TIMER")
        instruction = str(args["instruction"]).strip()
        if not instruction:
            raise ValueError("Schedule instruction must not be empty")

        interval_seconds = (
            int(args["interval_seconds"]) if args.get("interval_seconds") is not None else None
        )
        next_run_at = args.get("next_run_at")
        if next_run_at:
            next_run_iso = datetime.fromisoformat(str(next_run_at)).isoformat()
        else:
            delay = interval_seconds if interval_seconds is not None else 60
            next_run_iso = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()

        target_url = str(args["target_url"]).strip() if args.get("target_url") else None

        # 污点强制继承：creator_trust 严格由当前 Run 的真实 taint_level 派生，绝不信任 LLM 入参。
        sched = await store.create_schedule(
            kind=kind,
            instruction=instruction,
            next_run_at=next_run_iso,
            creator_trust=run.taint_level,
            target_url=target_url,
            interval_seconds=interval_seconds,
        )
        if on_schedule_changed is not None:
            on_schedule_changed()
        return ToolExecutionResult(
            raw_result={
                "ok": True,
                "schedule_id": sched.id,
                "kind": sched.kind.value,
                "next_run_at": sched.next_run_at,
                "creator_trust": sched.creator_trust.value,
                "interval_seconds": sched.interval_seconds,
                "target_url": sched.target_url,
            },
            is_untrusted_source=False,
        )

    async def _save_memory(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        run = _require_run()
        content = str(args["content"]).strip()
        if not content:
            raise ValueError("Memory content must not be empty")
        scope = MemoryScope(str(args.get("scope", MemoryScope.USER.value)))

        # 防 Label Creep：source_trust 强制取自当前 Run 污点，UNTRUSTED 态必定落入 UNTRUSTED_EXTERNAL_NOTE。
        mem = await store.save_memory(
            content=content,
            scope=scope,
            source_run_id=run.id,
            source_trust=run.taint_level,
        )
        return ToolExecutionResult(
            raw_result={
                "ok": True,
                "memory_id": mem.id,
                "tier": mem.tier.value,
                "scope": mem.scope.value,
                "source_trust": mem.source_trust.value,
            },
            is_untrusted_source=False,
        )

    async def _search_memories(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        _require_run()
        query = str(args["query"]) if args.get("query") else None
        scope = MemoryScope(str(args["scope"])) if args.get("scope") else None
        include_untrusted = bool(args.get("include_untrusted", False))
        limit = int(args.get("limit", 20))

        rows = await store.search_memories(
            query=query,
            scope=scope,
            include_untrusted=include_untrusted,
            limit=limit,
        )
        # 仅当结果中实际包含 UNTRUSTED_EXTERNAL_NOTE 时触发 TAINT_ELEVATED；
        # 默认仅检索 TRUSTED_USER_FACT 绝不污染当前 Run。
        loaded_untrusted = any(m.tier == MemoryTier.UNTRUSTED_EXTERNAL_NOTE for m in rows)
        return ToolExecutionResult(
            raw_result={
                "memories": [
                    {
                        "id": m.id,
                        "tier": m.tier.value,
                        "scope": m.scope.value,
                        "content": m.content,
                        "source_trust": m.source_trust.value,
                        "verified_by_user": m.verified_by_user,
                    }
                    for m in rows
                ],
                "count": len(rows),
                "loaded_untrusted": loaded_untrusted,
            },
            is_untrusted_source=loaded_untrusted,
        )

    registry.register(
        ToolSpec(
            name="set_timer",
            description="Suspend the current run until a future time or delay and wake up with a follow-up instruction.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "instruction": {"type": "string"},
                    "delay_seconds": {"type": "number"},
                    "wake_at": {"type": "string"},
                },
                "required": ["instruction"],
            },
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_set_timer,
        )
    )
    registry.register(
        ToolSpec(
            name="create_schedule",
            description="Register a recurring WATCH_PAGE or CRON_TASK schedule (inherits creator trust).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["WATCH_PAGE", "CRON_TASK"]},
                    "instruction": {"type": "string"},
                    "interval_seconds": {"type": "integer"},
                    "next_run_at": {"type": "string"},
                    "target_url": {"type": "string"},
                },
                "required": ["kind", "instruction"],
            },
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_create_schedule,
            assessor=assess_create_schedule,
        )
    )
    registry.register(
        ToolSpec(
            name="save_memory",
            description="Persist a memory item; tier is automatically enforced from the current run trust level.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "content": {"type": "string"},
                    "scope": {"type": "string", "enum": ["USER", "ENTITY", "TASK"]},
                },
                "required": ["content"],
            },
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_save_memory,
        )
    )
    registry.register(
        ToolSpec(
            name="search_memories",
            description="Search persisted memories. By default only TRUSTED_USER_FACT items are loaded.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "scope": {"type": "string", "enum": ["USER", "ENTITY", "TASK"]},
                    "include_untrusted": {"type": "boolean"},
                    "limit": {"type": "integer"},
                },
            },
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_search_memories,
        )
    )

"""事件溯源控制循环：支持租约心跳、安全点取消与崩溃对账。"""

from __future__ import annotations

import asyncio
from typing import Any

from personal_agent.agent.llm_client import LLMClient
from personal_agent.agent.state import (
    DEFAULT_SYSTEM_PROMPT,
    TERMINAL_INVOCATION_STATUSES,
    RunState,
    rebuild_run_state,
)
from personal_agent.db.models import (
    ActionClass,
    InvocationStatus,
    RiskLevel,
    RunStatus,
    make_step_id,
)
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.runtime.fault_injection import CrashPoint, FaultInjector, LeaseLostError
from personal_agent.tools.registry import (
    ReconcileMode,
    ReconcileOutcome,
    ToolRegistry,
    sanitize_and_truncate,
)


class LeaseHeartbeat:
    """异步上下文管理器：在后台定期为运行中的 Run 续期租约。"""

    def __init__(
        self,
        store: RuntimeStore,
        run_id: str,
        worker_id: str,
        *,
        lease_ttl_seconds: float = 30.0,
        renew_interval_seconds: float = 10.0,
    ) -> None:
        self._store = store
        self._run_id = run_id
        self._worker_id = worker_id
        self._lease_ttl = lease_ttl_seconds
        self._renew_interval = renew_interval_seconds
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self.lost = False

    async def __aenter__(self) -> "LeaseHeartbeat":
        self._task = asyncio.create_task(self._beat())
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _beat(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._renew_interval)
                return
            except asyncio.TimeoutError:
                pass
            ok = await self._store.renew_lease(
                self._run_id,
                self._worker_id,
                lease_ttl_seconds=self._lease_ttl,
            )
            if not ok:
                self.lost = True
                return


class ControlLoop:
    """基于 runtime.db 的无状态事件溯源执行循环。"""

    def __init__(
        self,
        *,
        store: RuntimeStore,
        llm_client: LLMClient,
        tool_registry: ToolRegistry,
        fault_injector: FaultInjector | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        lease_ttl_seconds: float = 30.0,
        heartbeat_interval_seconds: float = 10.0,
        tool_output_max_chars: int = 4000,
    ) -> None:
        self.store = store
        self.llm_client = llm_client
        self.tool_registry = tool_registry
        self.fault_injector = fault_injector or FaultInjector(None)
        self.system_prompt = system_prompt
        self.lease_ttl_seconds = lease_ttl_seconds
        self.heartbeat_interval_seconds = heartbeat_interval_seconds
        self.tool_output_max_chars = tool_output_max_chars

    async def execute_run(self, run_id: str, worker_id: str) -> RunStatus:
        """驱动已认领的 Run 执行，直到进入终态、挂起或丢失租约。"""
        async with LeaseHeartbeat(
            self.store,
            run_id,
            worker_id,
            lease_ttl_seconds=self.lease_ttl_seconds,
            renew_interval_seconds=self.heartbeat_interval_seconds,
        ) as hb:
            while True:
                if hb.lost:
                    raise LeaseLostError(f"Worker {worker_id} lost lease for {run_id}")

                state = await rebuild_run_state(
                    self.store,
                    run_id,
                    system_prompt=self.system_prompt,
                )

                # 安全点取消检查（绝不在写入中途强行中断）。
                if state.run.cancel_requested:
                    await self.store.mark_run_cancelled(run_id)
                    return RunStatus.CANCELLED

                # 预算熔断检查。
                if state.run.step_count >= state.run.max_steps and not state.pending_tool_calls:
                    await self.store.mark_run_failed(
                        run_id,
                        f"MAX_STEPS_EXCEEDED ({state.run.step_count}/{state.run.max_steps})",
                    )
                    return RunStatus.FAILED
                if state.run.token_used >= state.run.max_tokens and not state.pending_tool_calls:
                    await self.store.mark_run_failed(
                        run_id,
                        f"MAX_TOKENS_EXCEEDED ({state.run.token_used}/{state.run.max_tokens})",
                    )
                    return RunStatus.FAILED

                # 分支 A：完成最近一次 LLM_RESPONDED 轮次中所有待执行的工具调用。
                if state.pending_tool_calls:
                    branch_status = await self._process_pending_tools(state, hb)
                    if branch_status is not None:
                        return branch_status
                    continue

                # 分支 B：在任何数据库事务之外调用 LLM，并持久化 LLM_RESPONDED。
                turn_index = state.next_turn_index
                await self.store.record_llm_started(run_id, turn_index)
                try:
                    response = await self.llm_client.chat_complete(
                        messages=state.messages,
                        tools=self.tool_registry.openai_schemas(),
                        config=state.run.config_snapshot,
                    )
                except Exception as exc:
                    err = f"LLM call failed on turn {turn_index}: {type(exc).__name__}: {exc}"
                    await self.store.record_llm_failed(run_id, turn_index, err)
                    await self.store.mark_run_failed(run_id, err)
                    return RunStatus.FAILED

                await self.store.record_llm_responded(run_id, turn_index, response)

                if not response.tool_calls:
                    await self.store.mark_run_succeeded(run_id, response.content or "")
                    return RunStatus.SUCCEEDED

    async def _process_pending_tools(
        self,
        state: RunState,
        hb: LeaseHeartbeat,
    ) -> RunStatus | None:
        """执行或对账当前轮次中的所有待处理工具调用。

        若 Run 必须立即停止或挂起，返回对应的 RunStatus；否则返回 None 继续循环。
        """
        assert state.current_turn_index is not None
        turn_index = state.current_turn_index

        for tc in state.pending_tool_calls:
            if hb.lost:
                raise LeaseLostError(f"Lost lease while processing {state.run.id}")

            # 在并行批次的工具调用之间重新检查安全点取消标记。
            fresh_run = await self.store.get_run(state.run.id)
            if fresh_run is not None and fresh_run.cancel_requested:
                await self.store.mark_run_cancelled(state.run.id)
                return RunStatus.CANCELLED

            step_id = make_step_id(turn_index, tc.id)
            inv = state.invocations_by_step.get(step_id)

            if inv is not None and inv.status in TERMINAL_INVOCATION_STATUSES:
                continue

            spec = self.tool_registry.get(tc.name)
            if spec is None:
                if inv is None:
                    inv = await self.store.start_tool_invocation(
                        run_id=state.run.id,
                        turn_index=turn_index,
                        tool_call_id=tc.id,
                        tool_name=tc.name,
                        args=tc.arguments,
                        action_class=ActionClass.READ_INTERNAL,
                        risk_level=RiskLevel.LOW,
                    )
                await self.store.record_tool_failed(inv, f"Unknown tool: {tc.name}")
                continue

            # 崩溃恢复路径：前一个 Worker 在记录 STARTED 或 EXECUTING 后异常退出。
            if inv is not None and inv.status in (
                InvocationStatus.STARTED,
                InvocationStatus.EXECUTING,
            ):
                if spec.reconcile_mode == ReconcileMode.VERIFY:
                    assert spec.verifier is not None
                    rec = await spec.verifier(inv.idempotency_key)
                    if rec.outcome == ReconcileOutcome.ALREADY_COMMITTED:
                        raw = rec.result or {}
                        truncated = sanitize_and_truncate(raw, self.tool_output_max_chars)
                        await self.store.record_tool_succeeded(
                            inv,
                            raw,
                            truncated,
                            elevate_taint=spec.is_untrusted_source,
                            verified=True,
                        )
                        continue
                    if rec.outcome == ReconcileOutcome.UNKNOWN:
                        await self.store.record_tool_reconcile_unknown(
                            inv,
                            rec.reason or f"Verifier returned UNKNOWN for {spec.name}",
                        )
                        return RunStatus.NEEDS_HUMAN_RECONCILE
                    # NOT_EXECUTED -> 继续向下执行，并复用相同的 inv.idempotency_key 重试。

                elif spec.reconcile_mode == ReconcileMode.MANUAL:
                    if inv.status == InvocationStatus.EXECUTING:
                        await self.store.record_tool_reconcile_unknown(
                            inv,
                            f"Tool '{spec.name}' crashed in EXECUTING state and requires manual verification",
                        )
                        return RunStatus.NEEDS_HUMAN_RECONCILE
                    # status == STARTED（attempt_count == 0）表示外部调用尚未真正发出。

                # ReconcileMode.NONE -> 可安全直接重试。

            elif inv is not None and inv.status == InvocationStatus.UNKNOWN:
                return RunStatus.NEEDS_HUMAN_RECONCILE

            elif inv is not None and inv.status == InvocationStatus.WAITING_APPROVAL:
                return RunStatus.WAITING_APPROVAL

            # 首次执行：在产生外部副作用之前先持久化 TOOL_STARTED 与 idempotency_key。
            if inv is None:
                self.fault_injector.maybe_crash(
                    CrashPoint.BEFORE_TOOL_STARTED,
                    tool_name=spec.name,
                )
                inv = await self.store.start_tool_invocation(
                    run_id=state.run.id,
                    turn_index=turn_index,
                    tool_call_id=tc.id,
                    tool_name=spec.name,
                    args=tc.arguments,
                    action_class=spec.action_class,
                    risk_level=spec.risk_level,
                )
                self.fault_injector.maybe_crash(
                    CrashPoint.AFTER_TOOL_STARTED_BEFORE_EXECUTE,
                    tool_name=spec.name,
                )

            # 在事务外调用外部工具前先标记为 EXECUTING（attempt_count += 1）。
            inv = await self.store.mark_tool_executing(inv.idempotency_key)

            try:
                exec_result = await spec.handler(inv.args, inv.idempotency_key)
            except Exception as exc:
                await self.store.record_tool_failed(inv, f"{type(exc).__name__}: {exc}")
                continue

            self.fault_injector.maybe_crash(
                CrashPoint.AFTER_TOOL_RETURN_BEFORE_SUCCEEDED,
                tool_name=spec.name,
            )

            truncated = sanitize_and_truncate(
                exec_result.raw_result,
                max_chars=self.tool_output_max_chars,
            )
            await self.store.record_tool_succeeded(
                inv,
                exec_result.raw_result,
                truncated,
                elevate_taint=spec.is_untrusted_source or exec_result.is_untrusted_source,
                verified=False,
            )

        return None

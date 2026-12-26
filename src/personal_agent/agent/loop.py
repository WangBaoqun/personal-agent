"""事件溯源控制循环：支持租约心跳、安全点取消与崩溃对账。"""

from __future__ import annotations

import asyncio
from typing import Any

from personal_agent.agent.llm_client import LLMClient
from personal_agent.agent.state import (
    DEFAULT_SYSTEM_PROMPT,
    RunState,
    rebuild_run_state,
)
from personal_agent.db.models import PolicyMode, RunStatus
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.runtime.fault_injection import FaultInjector, LeaseLostError
from personal_agent.tools.middleware import PolicyDataProvider, ToolMiddleware
from personal_agent.tools.registry import ToolRegistry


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
        middleware: ToolMiddleware | None = None,
        policy_mode: PolicyMode = PolicyMode.V1_1_SINK_PROVENANCE,
        policy_data_provider: PolicyDataProvider | None = None,
        allowed_domains: frozenset[str] | set[str] = frozenset(),
        fault_injector: FaultInjector | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        lease_ttl_seconds: float = 30.0,
        heartbeat_interval_seconds: float = 10.0,
        tool_output_max_chars: int = 4000,
        approval_ttl_seconds: float = 86400.0,
    ) -> None:
        self.store = store
        self.llm_client = llm_client
        self.tool_registry = tool_registry
        self.fault_injector = fault_injector or FaultInjector(None)
        self.system_prompt = system_prompt
        self.lease_ttl_seconds = lease_ttl_seconds
        self.heartbeat_interval_seconds = heartbeat_interval_seconds
        self.tool_output_max_chars = tool_output_max_chars
        self.middleware = middleware or ToolMiddleware(
            store=store,
            tool_registry=tool_registry,
            policy_mode=policy_mode,
            policy_data_provider=policy_data_provider,
            allowed_domains=allowed_domains,
            fault_injector=self.fault_injector,
            tool_output_max_chars=tool_output_max_chars,
            approval_ttl_seconds=approval_ttl_seconds,
        )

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
        """通过 ToolMiddleware 顺序分发当前轮次中的所有待处理工具调用。

        若 Run 必须立即停止或挂起，返回对应的 RunStatus；否则返回 None 继续循环。
        """
        assert state.current_turn_index is not None
        turn_index = state.current_turn_index

        for tc in state.pending_tool_calls:
            if hb.lost:
                raise LeaseLostError(f"Lost lease while processing {state.run.id}")

            # 在并行批次的工具调用之间重新检查安全点取消标记，并同步最新 Run 状态。
            fresh_run = await self.store.get_run(state.run.id)
            if fresh_run is not None:
                state.run = fresh_run
                if fresh_run.cancel_requested:
                    await self.store.mark_run_cancelled(state.run.id)
                    return RunStatus.CANCELLED

            branch_status = await self.middleware.handle_tool_call(state, turn_index, tc)
            if branch_status is not None:
                return branch_status

        return None

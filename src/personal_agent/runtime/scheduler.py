"""后台 Durable Scheduler：DB 轮询 + 本地唤醒事件 + 过期审批回收 + 污点继承调度。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from personal_agent.db.models import ConfigSnapshot
from personal_agent.db.runtime_store import RuntimeStore


class DurableScheduler:
    """扫描到期 schedules（WATCH_PAGE / CRON_TASK / RUN_TIMER）与过期 approvals，并唤醒 Worker。"""

    def __init__(
        self,
        *,
        store: RuntimeStore,
        config_provider: Callable[[], ConfigSnapshot],
        on_run_ready: Callable[[], None] | None = None,
        poll_interval_seconds: float = 1.0,
    ) -> None:
        self.store = store
        self.config_provider = config_provider
        self.on_run_ready = on_run_ready
        self.poll_interval_seconds = poll_interval_seconds
        self._wakeup = asyncio.Event()
        self._stop = asyncio.Event()

    def notify(self) -> None:
        """在新增定时任务或修改调度后立即唤醒调度器，减少轮询延迟。"""
        self._wakeup.set()

    def stop(self) -> None:
        self._stop.set()
        self._wakeup.set()

    async def tick(
        self,
        *,
        now_iso: str | None = None,
        trace_context: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """执行单次调度检查：过期审批回收 + 到期 schedules 触发。"""
        expired = await self.store.expire_pending_approvals(now_iso=now_iso)
        fired = await self.store.fire_due_schedules(
            self.config_provider(),
            now_iso=now_iso,
            trace_context=trace_context,
        )
        if (expired or fired) and self.on_run_ready is not None:
            self.on_run_ready()
        return {
            "expired_approvals": [a.id for a in expired],
            "fired_schedules": fired,
        }

    async def run_forever(self) -> None:
        """持续运行的后台调度循环。"""
        while not self._stop.is_set():
            await self.tick()
            self._wakeup.clear()
            try:
                await asyncio.wait_for(self._wakeup.wait(), timeout=self.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

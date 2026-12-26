"""异步 Agent Worker：原子租约认领、本地唤醒与持续轮询。"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING

from personal_agent.db.models import RunStatus
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.runtime.fault_injection import LeaseLostError

if TYPE_CHECKING:
    from personal_agent.agent.loop import ControlLoop


class AgentWorker:
    """从 runtime.db 认领可执行 Run，并交由 ControlLoop 驱动执行。"""

    def __init__(
        self,
        *,
        store: RuntimeStore,
        control_loop: ControlLoop,
        worker_id: str | None = None,
        lease_ttl_seconds: float = 30.0,
        poll_interval_seconds: float = 0.5,
    ) -> None:
        self.store = store
        self.control_loop = control_loop
        self.worker_id = worker_id or f"worker_{uuid.uuid4().hex[:8]}"
        self.lease_ttl_seconds = lease_ttl_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self._wakeup = asyncio.Event()
        self._stop = asyncio.Event()

    def notify(self) -> None:
        """在入队或恢复 Run 后，立即在本地唤醒正在轮询的 Worker。"""
        self._wakeup.set()

    def stop(self) -> None:
        self._stop.set()
        self._wakeup.set()

    async def run_once(self) -> tuple[str, RunStatus] | None:
        """尝试认领并执行单个符合条件的 Run。"""
        run = await self.store.claim_next_run(
            worker_id=self.worker_id,
            lease_ttl_seconds=self.lease_ttl_seconds,
        )
        if run is None:
            return None
        try:
            status = await self.control_loop.execute_run(run.id, self.worker_id)
            return (run.id, status)
        except LeaseLostError:
            return (run.id, RunStatus.RUNNING)

    async def run_forever(self) -> None:
        """后台 Worker 主循环：认领任务并执行，或等待唤醒信号/轮询超时。"""
        while not self._stop.is_set():
            result = await self.run_once()
            if result is not None:
                continue
            self._wakeup.clear()
            try:
                await asyncio.wait_for(self._wakeup.wait(), timeout=self.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

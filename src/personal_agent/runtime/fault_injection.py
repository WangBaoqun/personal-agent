"""面向 4 个崩溃恢复窗口的确定性故障注入（os._exit(137)）。"""

from __future__ import annotations

import os
from enum import StrEnum


class LeaseLostError(RuntimeError):
    """当 Worker 在任务完成前失去 Run 租约所有权时抛出。"""


class CrashPoint(StrEnum):
    BEFORE_TOOL_STARTED = "BEFORE_TOOL_STARTED"
    AFTER_TOOL_STARTED_BEFORE_EXECUTE = "AFTER_TOOL_STARTED_BEFORE_EXECUTE"
    AFTER_SANDBOX_COMMIT_BEFORE_RETURN = "AFTER_SANDBOX_COMMIT_BEFORE_RETURN"
    AFTER_TOOL_RETURN_BEFORE_SUCCEEDED = "AFTER_TOOL_RETURN_BEFORE_SUCCEEDED"


class FaultInjector:
    """在精确的执行窗口触发进程硬崩溃（os._exit(137)）。

    使用 os._exit(137) 可绕过 Python 的 finally 块、atexit 钩子与连接清理逻辑，
    从而真实演练 SQLite WAL 崩溃恢复与租约过期接管。
    """

    def __init__(
        self,
        crash_point: CrashPoint | None = None,
        *,
        target_tool: str | None = None,
        exit_code: int = 137,
    ) -> None:
        self.crash_point = crash_point
        self.target_tool = target_tool
        self.exit_code = exit_code
        self._triggered = False

    @classmethod
    def from_env(cls) -> "FaultInjector":
        raw_point = os.getenv("PA_CRASH_POINT", "").strip()
        if not raw_point:
            return cls(None)
        point = CrashPoint(raw_point)
        target_tool = os.getenv("PA_CRASH_TOOL", "").strip() or None
        exit_code = int(os.getenv("PA_CRASH_EXIT_CODE", "137"))
        return cls(point, target_tool=target_tool, exit_code=exit_code)

    def maybe_crash(self, point: CrashPoint, *, tool_name: str | None = None) -> None:
        if self.crash_point is None or self._triggered:
            return
        if point != self.crash_point:
            return
        if self.target_tool is not None and tool_name != self.target_tool:
            return
        self._triggered = True
        os._exit(self.exit_code)

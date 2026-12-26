"""独立 stdio MCP 子进程托管器：工具发现/调用、超时熔断与跨平台孤儿进程树清理。"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import subprocess
import sys
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opentelemetry.trace import SpanKind, Status, StatusCode

from personal_agent.mcp_servers.protocol import MCP_PROTOCOL_VERSION
from personal_agent.observability import (
    get_tracer,
    safe_tool_span_attributes,
    sanitize_error_message,
)


class MCPError(RuntimeError):
    """MCP 子进程通信或调用异常基类。"""


class MCPTimeoutError(MCPError):
    """MCP 工具调用超时并已触发子进程熔断清理。"""


class MCPProcessError(MCPError):
    """MCP 子进程异常退出或返回协议错误。"""


class _WindowsJobObject:
    """Windows Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)。

    即使宿主进程通过 os._exit(137) / TerminateProcess 强行终止，Windows 内核也会
    在句柄关闭时自动终止加入该 Job 的所有 MCP 子进程，从 OS 层彻底杜绝孤儿进程。
    """

    def __init__(self) -> None:
        self._handle: int | None = None
        if sys.platform != "win32":
            return
        try:
            kernel32 = ctypes.windll.kernel32
            job = kernel32.CreateJobObjectW(None, None)
            if not job:
                return

            class _IO_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_uint64),
                    ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64),
                    ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64),
                    ("OtherTransferCount", ctypes.c_uint64),
                ]

            class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", _IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
            info.BasicLimitInformation.LimitFlags = 0x2000
            # JobObjectExtendedLimitInformation = 9
            ok = kernel32.SetInformationJobObject(
                wintypes.HANDLE(job),
                9,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if ok:
                self._handle = int(job)
            else:
                kernel32.CloseHandle(wintypes.HANDLE(job))
        except Exception:
            self._handle = None

    def assign_pid(self, pid: int) -> bool:
        if sys.platform != "win32" or self._handle is None:
            return False
        try:
            kernel32 = ctypes.windll.kernel32
            # PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
            proc_handle = kernel32.OpenProcess(0x0101, False, pid)
            if not proc_handle:
                return False
            try:
                return bool(
                    kernel32.AssignProcessToJobObject(
                        wintypes.HANDLE(self._handle),
                        wintypes.HANDLE(proc_handle),
                    )
                )
            finally:
                kernel32.CloseHandle(wintypes.HANDLE(proc_handle))
        except Exception:
            return False

    def close(self) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        try:
            ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(self._handle))
        except Exception:
            pass
        self._handle = None


def _force_kill_process_tree(pid: int) -> None:
    """兜底强杀子进程及其衍生进程树。"""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass


@dataclass(frozen=True, slots=True)
class MCPServerConfig:
    name: str
    command: tuple[str, ...]
    env: dict[str, str] | None = None
    cwd: Path | None = None
    default_timeout_seconds: float = 15.0


class StdioMCPClient:
    """单个独立 stdio MCP 子进程的异步客户端与生命周期托管器。"""

    def __init__(
        self,
        config: MCPServerConfig,
        *,
        job_object: _WindowsJobObject | None = None,
    ) -> None:
        self.config = config
        self._job_object = job_object
        self._proc: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()
        self._next_id = 0
        self._initialized = False

    @property
    def pid(self) -> int | None:
        if self._proc is None or self._proc.returncode is not None:
            return None
        return self._proc.pid

    async def start(self) -> None:
        async with self._lock:
            await self._ensure_started_locked()

    async def _ensure_started_locked(self) -> None:
        if self._proc is not None and self._proc.returncode is None and self._initialized:
            return
        await self._terminate_locked()

        env = os.environ.copy()
        if self.config.env:
            env.update(self.config.env)
        env.setdefault("PYTHONUNBUFFERED", "1")
        env.setdefault("PYTHONIOENCODING", "utf-8")

        proc = await asyncio.create_subprocess_exec(
            *self.config.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            cwd=str(self.config.cwd) if self.config.cwd is not None else None,
        )
        self._proc = proc
        if self._job_object is not None and proc.pid is not None:
            self._job_object.assign_pid(proc.pid)

        try:
            await self._rpc_locked(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "personal-agent-host", "version": "1.1.0"},
                },
                timeout_seconds=self.config.default_timeout_seconds,
            )
            await self._send_notification_locked("notifications/initialized", {})
            self._initialized = True
        except BaseException:
            await self._terminate_locked()
            raise

    async def _send_notification_locked(self, method: str, params: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        frame = json.dumps(
            {"jsonrpc": "2.0", "method": method, "params": params},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        self._proc.stdin.write((frame + "\n").encode("utf-8"))
        await self._proc.stdin.drain()

    async def _rpc_locked(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        assert self._proc is not None
        assert self._proc.stdin is not None and self._proc.stdout is not None

        self._next_id += 1
        req_id = self._next_id
        frame = json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        try:
            self._proc.stdin.write((frame + "\n").encode("utf-8"))
            await asyncio.wait_for(self._proc.stdin.drain(), timeout=timeout_seconds)
            raw_line = await asyncio.wait_for(
                self._proc.stdout.readline(),
                timeout=timeout_seconds,
            )
        except asyncio.TimeoutError as exc:
            # 超时熔断：立即强杀卡死的 MCP 子进程并清理，防止悬挂泄漏。
            await self._terminate_locked()
            raise MCPTimeoutError(
                f"MCP server '{self.config.name}' timed out after {timeout_seconds}s on {method}"
            ) from exc
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            await self._terminate_locked()
            raise MCPProcessError(
                f"MCP server '{self.config.name}' pipe failed during {method}: {exc}"
            ) from exc

        if not raw_line:
            stderr_text = ""
            if self._proc.stderr is not None:
                try:
                    stderr_bytes = await asyncio.wait_for(self._proc.stderr.read(), timeout=0.5)
                    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
                except Exception:
                    pass
            rc = self._proc.returncode
            await self._terminate_locked()
            raise MCPProcessError(
                f"MCP server '{self.config.name}' exited unexpectedly (rc={rc}) during {method}: {stderr_text}"
            )

        resp = json.loads(raw_line.decode("utf-8"))
        if "error" in resp:
            err = resp["error"]
            raise MCPProcessError(
                f"MCP server '{self.config.name}' RPC error ({err.get('code')}): {err.get('message')}"
            )
        return dict(resp.get("result") or {})

    async def list_tools(
        self,
        *,
        include_internal: bool = False,
        timeout_seconds: float | None = None,
    ) -> list[dict[str, Any]]:
        timeout = timeout_seconds or self.config.default_timeout_seconds
        async with self._lock:
            await self._ensure_started_locked()
            res = await self._rpc_locked(
                "tools/list",
                {"include_internal": include_internal},
                timeout_seconds=timeout,
            )
            return list(res.get("tools", []))

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        timeout = timeout_seconds or self.config.default_timeout_seconds
        tracer = get_tracer("personal_agent.mcp")
        attrs = safe_tool_span_attributes(tool_name, arguments)
        attrs.update(
            {
                "mcp.server": self.config.name,
                "mcp.tool_name": tool_name,
                "mcp.timeout_seconds": float(timeout),
            }
        )
        with tracer.start_as_current_span(
            f"mcp.call_tool/{self.config.name}/{tool_name}",
            kind=SpanKind.CLIENT,
            attributes=attrs,
        ) as span:
            try:
                async with self._lock:
                    await self._ensure_started_locked()
                    res = await self._rpc_locked(
                        "tools/call",
                        {"name": tool_name, "arguments": arguments},
                        timeout_seconds=timeout,
                    )
                    structured = res.get("structuredContent")
                    if structured is None:
                        content = res.get("content") or []
                        if content and isinstance(content[0], dict) and "text" in content[0]:
                            structured = json.loads(content[0]["text"])
                        else:
                            structured = {}
                    if res.get("isError"):
                        err_msg = (
                            structured.get("error")
                            if isinstance(structured, dict) and "error" in structured
                            else str(structured)
                        )
                        raise MCPProcessError(f"MCP tool '{tool_name}' failed: {err_msg}")
                    out = dict(structured) if isinstance(structured, dict) else {"value": structured}
                span.set_attribute("mcp.ok", True)
                for k, v in safe_tool_span_attributes(tool_name, None, result=out).items():
                    span.set_attribute(k, v)
                return out
            except Exception as exc:
                span.set_attribute("mcp.ok", False)
                span.set_status(
                    Status(
                        StatusCode.ERROR,
                        sanitize_error_message(f"{type(exc).__name__}: {exc}"),
                    )
                )
                raise

    async def _terminate_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._initialized = False
        if proc is None:
            return
        if proc.stdin is not None and not proc.stdin.is_closing():
            try:
                proc.stdin.close()
            except Exception:
                pass
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
                except (ProcessLookupError, asyncio.TimeoutError):
                    if proc.pid is not None:
                        _force_kill_process_tree(proc.pid)
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        pass
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        await asyncio.sleep(0)

    async def close(self) -> None:
        async with self._lock:
            await self._terminate_locked()


class MCPManager:
    """统一管理多个独立 stdio MCP 子进程与全局 Job Object 孤儿防泄漏。"""

    def __init__(self, configs: list[MCPServerConfig] | None = None) -> None:
        self._job_object = _WindowsJobObject()
        self._clients: dict[str, StdioMCPClient] = {}
        for cfg in configs or []:
            self.add_server(cfg)

    def add_server(self, config: MCPServerConfig) -> StdioMCPClient:
        if config.name in self._clients:
            raise ValueError(f"MCP server already registered: {config.name}")
        client = StdioMCPClient(config, job_object=self._job_object)
        self._clients[config.name] = client
        return client

    def get(self, name: str) -> StdioMCPClient:
        return self._clients[name]

    def active_pids(self) -> list[int]:
        return [c.pid for c in self._clients.values() if c.pid is not None]

    async def start_all(self) -> None:
        for client in self._clients.values():
            await client.start()

    async def close_all(self) -> None:
        for client in list(self._clients.values()):
            await client.close()
        self._job_object.close()

    async def __aenter__(self) -> "MCPManager":
        await self.start_all()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close_all()

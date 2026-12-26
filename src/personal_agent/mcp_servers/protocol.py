"""轻量标准 MCP JSON-RPC 2.0 over stdio 服务端基础框架。

严格遵循单行 JSON-RPC 2.0（initialize / notifications/initialized / ping / tools/list / tools/call），
stdout 仅输出协议帧，stdin 收到 EOF 时立即退出，保证父进程异常退出后不残留孤儿子进程。
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

MCP_PROTOCOL_VERSION = "2024-11-05"

MCPToolHandler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass(frozen=True, slots=True)
class MCPToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: MCPToolHandler
    internal: bool = False  # 内部对账/前置条件辅助工具，不暴露给 LLM tools/list


class StdioMCPServer:
    """运行在独立子进程中的异步 stdio MCP 服务端。"""

    def __init__(self, name: str, version: str = "1.1.0") -> None:
        self.name = name
        self.version = version
        self._tools: dict[str, MCPToolDefinition] = {}

    def register_tool(
        self,
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler: MCPToolHandler,
        internal: bool = False,
    ) -> None:
        self._tools[name] = MCPToolDefinition(
            name=name,
            description=description,
            input_schema=input_schema,
            handler=handler,
            internal=internal,
        )

    def _write_frame(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    async def _handle_request(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        # Notification（无 id）无需回包
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": self.name, "version": self.version},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            include_internal = bool(params.get("include_internal", False))
            tools_out = [
                {
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.input_schema,
                }
                for t in sorted(self._tools.values(), key=lambda x: x.name)
                if include_internal or not t.internal
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_out}}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            tool = self._tools.get(tool_name)
            if tool is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }
            try:
                result = await tool.handler(dict(arguments))
            except Exception as exc:
                err_payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(result, ensure_ascii=False),
                        }
                    ],
                    "structuredContent": result,
                    "isError": False,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    async def serve_stdio(self) -> None:
        """持续读取 stdin 的 JSON-RPC 帧直至 EOF。"""
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8")
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")

        while True:
            raw_line = await asyncio.to_thread(sys.stdin.readline)
            if not raw_line:
                # 父进程关闭管道或崩溃退出 -> 子进程立即有序退出，杜绝孤儿残留。
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                self._write_frame(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    }
                )
                continue
            resp = await self._handle_request(msg)
            if resp is not None:
                self._write_frame(resp)

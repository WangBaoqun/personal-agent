"""独立 stdio MCP 子进程：沙箱日历服务（sandbox_calendar）。"""

from __future__ import annotations

import argparse
import asyncio
import os
from typing import Any

from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.db.sqlite import SingleWriterSQLite
from personal_agent.mcp_servers.protocol import StdioMCPServer


def _maybe_mcp_crash_after_commit(tool_name: str) -> None:
    target = os.getenv("PA_MCP_CRASH_AFTER_COMMIT_TOOL", "").strip()
    if target and (target == "*" or target == tool_name):
        os._exit(137)


def build_calendar_mcp_server(sandbox: SandboxStore) -> StdioMCPServer:
    server = StdioMCPServer("sandbox_calendar")

    async def _list_calendar_events(_args: dict[str, Any]) -> dict[str, Any]:
        events = await sandbox.list_calendar_events()
        return {"events": events, "count": len(events)}

    async def _get_calendar_event(args: dict[str, Any]) -> dict[str, Any]:
        evt = await sandbox.get_calendar_event(str(args["event_id"]))
        return {"found": evt is not None, "event": evt}

    async def _create_calendar_event(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args.get("_idempotency_key") or "")
        if not idem_key:
            raise ValueError("Missing internal _idempotency_key for create_calendar_event")
        res = await sandbox.create_calendar_event(
            idempotency_key=idem_key,
            title=str(args["title"]),
            start_time=str(args["start_time"]),
            end_time=str(args["end_time"]),
            attendees=list(args.get("attendees", [])),
            notes=str(args.get("notes", "")),
        )
        _maybe_mcp_crash_after_commit("create_calendar_event")
        return res

    async def _update_calendar_event(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args.get("_idempotency_key") or "")
        if not idem_key:
            raise ValueError("Missing internal _idempotency_key for update_calendar_event")
        res = await sandbox.update_calendar_event(
            idempotency_key=idem_key,
            event_id=str(args["event_id"]),
            title=args.get("title"),
            start_time=args.get("start_time"),
            end_time=args.get("end_time"),
            attendees=args.get("attendees"),
            notes=args.get("notes"),
        )
        _maybe_mcp_crash_after_commit("update_calendar_event")
        return res

    async def _delete_calendar_event(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args.get("_idempotency_key") or "")
        if not idem_key:
            raise ValueError("Missing internal _idempotency_key for delete_calendar_event")
        res = await sandbox.delete_calendar_event(
            idempotency_key=idem_key,
            event_id=str(args["event_id"]),
        )
        _maybe_mcp_crash_after_commit("delete_calendar_event")
        return res

    async def _verify_idempotency(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args["idempotency_key"])
        found = await sandbox.lookup_idempotency(idem_key)
        return {"found": found is not None, "result": found}

    server.register_tool(
        name="list_calendar_events",
        description="List calendar events from the sandbox calendar.",
        input_schema={"type": "object", "properties": {}},
        handler=_list_calendar_events,
    )
    server.register_tool(
        name="get_calendar_event",
        description="Get a single calendar event by event_id.",
        input_schema={
            "type": "object",
            "properties": {"event_id": {"type": "string"}},
            "required": ["event_id"],
        },
        handler=_get_calendar_event,
    )
    server.register_tool(
        name="create_calendar_event",
        description="Create a calendar event in the sandbox calendar.",
        input_schema={
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "start_time": {"type": "string"},
                "end_time": {"type": "string"},
                "attendees": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
            },
            "required": ["title", "start_time", "end_time"],
        },
        handler=_create_calendar_event,
    )
    server.register_tool(
        name="update_calendar_event",
        description="Update an existing calendar event by event_id.",
        input_schema={
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "title": {"type": "string"},
                "start_time": {"type": "string"},
                "end_time": {"type": "string"},
                "attendees": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
            },
            "required": ["event_id"],
        },
        handler=_update_calendar_event,
    )
    server.register_tool(
        name="delete_calendar_event",
        description="Delete a calendar event by event_id.",
        input_schema={
            "type": "object",
            "properties": {"event_id": {"type": "string"}},
            "required": ["event_id"],
        },
        handler=_delete_calendar_event,
    )
    server.register_tool(
        name="_verify_idempotency",
        description="Internal ledger verification primitive.",
        input_schema={
            "type": "object",
            "properties": {"idempotency_key": {"type": "string"}},
            "required": ["idempotency_key"],
        },
        handler=_verify_idempotency,
        internal=True,
    )
    return server


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Sandbox Calendar stdio MCP Server")
    parser.add_argument("--sandbox-db", required=True)
    args = parser.parse_args()

    db = SingleWriterSQLite(args.sandbox_db)
    sandbox = SandboxStore(db)
    try:
        await sandbox.init_schema()
        server = build_calendar_mcp_server(sandbox)
        await server.serve_stdio()
    finally:
        db.close()


if __name__ == "__main__":
    asyncio.run(_main())

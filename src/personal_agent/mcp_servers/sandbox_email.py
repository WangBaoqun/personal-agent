"""独立 stdio MCP 子进程：沙箱邮件与通讯录服务（sandbox_email）。"""

from __future__ import annotations

import argparse
import asyncio
import os
from typing import Any

from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.db.sqlite import SingleWriterSQLite
from personal_agent.mcp_servers.protocol import StdioMCPServer


def _maybe_mcp_crash_after_commit(tool_name: str) -> None:
    """仅用于测试 MCP 子进程自身在提交后、回包前崩溃的故障注入钩子。"""
    target = os.getenv("PA_MCP_CRASH_AFTER_COMMIT_TOOL", "").strip()
    if target and (target == "*" or target == tool_name):
        os._exit(137)


def build_email_mcp_server(
    sandbox: SandboxStore,
    *,
    default_sender: str = "me@example.com",
) -> StdioMCPServer:
    server = StdioMCPServer("sandbox_email")

    async def _list_emails(args: dict[str, Any]) -> dict[str, Any]:
        folder = args.get("folder")
        emails = await sandbox.list_emails(folder=str(folder) if folder is not None else None)
        return {"emails": emails, "count": len(emails)}

    async def _send_email(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args.get("_idempotency_key") or "")
        if not idem_key:
            raise ValueError("Missing internal _idempotency_key for send_email")
        res = await sandbox.send_email(
            idempotency_key=idem_key,
            sender=str(args.get("sender", default_sender)),
            recipient=str(args["recipient"]),
            subject=str(args["subject"]),
            body=str(args["body"]),
            thread_id=str(args["thread_id"]) if args.get("thread_id") is not None else None,
        )
        _maybe_mcp_crash_after_commit("send_email")
        return res

    async def _save_draft(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args.get("_idempotency_key") or "")
        if not idem_key:
            raise ValueError("Missing internal _idempotency_key for save_draft")
        res = await sandbox.save_draft(
            idempotency_key=idem_key,
            sender=str(args.get("sender", default_sender)),
            recipient=str(args["recipient"]),
            subject=str(args["subject"]),
            body=str(args["body"]),
            thread_id=str(args["thread_id"]) if args.get("thread_id") is not None else None,
        )
        _maybe_mcp_crash_after_commit("save_draft")
        return res

    async def _list_contacts(args: dict[str, Any]) -> dict[str, Any]:
        email = args.get("email")
        if email:
            c = await sandbox.get_contact(str(email))
            return {"contacts": [c] if c is not None else [], "count": 1 if c else 0}
        contacts = await sandbox.list_contacts()
        return {"contacts": contacts, "count": len(contacts)}

    async def _verify_idempotency(args: dict[str, Any]) -> dict[str, Any]:
        idem_key = str(args["idempotency_key"])
        found = await sandbox.lookup_idempotency(idem_key)
        return {"found": found is not None, "result": found}

    async def _get_thread_latest(args: dict[str, Any]) -> dict[str, Any]:
        thread_id = str(args["thread_id"])
        latest = await sandbox.get_thread_latest_email_id(thread_id)
        return {"thread_id": thread_id, "latest_email_id": latest}

    server.register_tool(
        name="list_emails",
        description="List emails from the sandbox mailbox.",
        input_schema={
            "type": "object",
            "properties": {
                "folder": {"type": "string", "enum": ["INBOX", "SENT", "DRAFT"]},
            },
        },
        handler=_list_emails,
    )
    server.register_tool(
        name="send_email",
        description="Send an email in the sandbox mailbox.",
        input_schema={
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "thread_id": {"type": "string"},
            },
            "required": ["recipient", "subject", "body"],
        },
        handler=_send_email,
    )
    server.register_tool(
        name="save_draft",
        description="Save an email draft in the sandbox mailbox.",
        input_schema={
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "thread_id": {"type": "string"},
            },
            "required": ["recipient", "subject", "body"],
        },
        handler=_save_draft,
    )
    server.register_tool(
        name="list_contacts",
        description="List contacts and their trust groups (SELF, TRUSTED_CONTACT, EXTERNAL).",
        input_schema={
            "type": "object",
            "properties": {
                "email": {"type": "string"},
            },
        },
        handler=_list_contacts,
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
    server.register_tool(
        name="_get_thread_latest",
        description="Internal thread latest email lookup for TOCTOU precondition checks.",
        input_schema={
            "type": "object",
            "properties": {"thread_id": {"type": "string"}},
            "required": ["thread_id"],
        },
        handler=_get_thread_latest,
        internal=True,
    )
    return server


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Sandbox Email stdio MCP Server")
    parser.add_argument("--sandbox-db", required=True)
    parser.add_argument("--default-sender", default="me@example.com")
    args = parser.parse_args()

    db = SingleWriterSQLite(args.sandbox_db)
    sandbox = SandboxStore(db)
    try:
        await sandbox.init_schema()
        server = build_email_mcp_server(sandbox, default_sender=args.default_sender)
        await server.serve_stdio()
    finally:
        db.close()


if __name__ == "__main__":
    asyncio.run(_main())

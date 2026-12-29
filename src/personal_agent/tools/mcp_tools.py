"""将三套独立 stdio MCP 服务（sandbox_email / sandbox_calendar / page_watcher）接入 ToolRegistry。"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from personal_agent.db.models import ActionClass, RiskLevel, TrustGroup
from personal_agent.mcp_servers.client import MCPManager, MCPServerConfig
from personal_agent.runtime.fault_injection import CrashPoint, FaultInjector
from personal_agent.tools.middleware import PolicyDataProvider
from personal_agent.tools.policy import (
    assess_create_calendar_event,
    assess_delete_calendar_event,
    assess_fetch_webpage,
    assess_register_watched_page,
    assess_send_email,
    assess_update_calendar_event,
)
from personal_agent.tools.registry import (
    ReconcileMode,
    ReconcileOutcome,
    ReconcileResult,
    ToolExecutionResult,
    ToolRegistry,
    ToolSpec,
)


def build_default_mcp_manager(
    sandbox_db_path: str | Path,
    *,
    allowed_domains: frozenset[str] | set[str] = frozenset(),
    default_sender: str = "me@example.com",
    default_timeout_seconds: float = 15.0,
    extra_env: dict[str, str] | None = None,
) -> MCPManager:
    """构建托管 sandbox_email、sandbox_calendar 与 page_watcher 三个独立 stdio MCP 的管理器。"""
    db_str = str(Path(sandbox_db_path).resolve())
    src_root = str(Path(__file__).resolve().parents[2])
    env: dict[str, str] = {}
    existing_pp = os.environ.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root
    if extra_env:
        env.update(extra_env)

    allowed_arg = ",".join(sorted(d.strip().lower() for d in allowed_domains if d.strip()))

    return MCPManager(
        [
            MCPServerConfig(
                name="sandbox_email",
                command=(
                    sys.executable,
                    "-m",
                    "personal_agent.mcp_servers.sandbox_email",
                    "--sandbox-db",
                    db_str,
                    "--default-sender",
                    default_sender,
                ),
                env=dict(env),
                default_timeout_seconds=default_timeout_seconds,
            ),
            MCPServerConfig(
                name="sandbox_calendar",
                command=(
                    sys.executable,
                    "-m",
                    "personal_agent.mcp_servers.sandbox_calendar",
                    "--sandbox-db",
                    db_str,
                ),
                env=dict(env),
                default_timeout_seconds=default_timeout_seconds,
            ),
            MCPServerConfig(
                name="page_watcher",
                command=(
                    sys.executable,
                    "-m",
                    "personal_agent.mcp_servers.page_watcher",
                    "--sandbox-db",
                    db_str,
                    "--allowed-domains",
                    allowed_arg,
                ),
                env=dict(env),
                default_timeout_seconds=default_timeout_seconds,
            ),
        ]
    )


def make_mcp_policy_provider(mcp_manager: MCPManager) -> PolicyDataProvider:
    """通过 stdio MCP 服务实时查询联系人信任分组、已注册监控页 URL 与存量日程参与者。"""

    async def _provider() -> tuple[
        dict[str, TrustGroup], frozenset[str], dict[str, tuple[str, ...]]
    ]:
        email_client = mcp_manager.get("sandbox_email")
        calendar_client = mcp_manager.get("sandbox_calendar")
        page_client = mcp_manager.get("page_watcher")
        contacts_res = await email_client.call_tool("list_contacts", {})
        contacts = {
            str(r["email"]).strip().lower(): TrustGroup(str(r["trust_group"]))
            for r in contacts_res.get("contacts", [])
        }
        pages_res = await page_client.call_tool("list_watched_pages", {})
        watched_urls = frozenset(
            str(p["url"]).strip() for p in pages_res.get("pages", [])
        )
        events_res = await calendar_client.call_tool("list_calendar_events", {})
        calendar_event_attendees = {
            str(ev["id"]): tuple(
                str(a).strip().lower() for a in (ev.get("attendees") or []) if str(a).strip()
            )
            for ev in events_res.get("events", [])
        }
        return (contacts, watched_urls, calendar_event_attendees)

    return _provider


def register_mcp_tools(
    registry: ToolRegistry,
    mcp_manager: MCPManager,
    *,
    fault_injector: FaultInjector | None = None,
) -> None:
    """将 3 个独立 stdio MCP 子进程的工具全部注册到 ToolRegistry，透明注入幂等键与对账器。"""
    injector = fault_injector or FaultInjector(None)
    email_client = mcp_manager.get("sandbox_email")
    calendar_client = mcp_manager.get("sandbox_calendar")
    page_client = mcp_manager.get("page_watcher")

    def _make_verifier(client_name: str):
        client = mcp_manager.get(client_name)

        async def _verify(idempotency_key: str) -> ReconcileResult:
            res = await client.call_tool(
                "_verify_idempotency",
                {"idempotency_key": idempotency_key},
            )
            if res.get("found"):
                return ReconcileResult(
                    outcome=ReconcileOutcome.ALREADY_COMMITTED,
                    result=res.get("result"),
                    reason=f"Verified via MCP server '{client_name}' idempotency_ledger",
                )
            return ReconcileResult(
                outcome=ReconcileOutcome.NOT_EXECUTED,
                result=None,
                reason=f"Not found in MCP server '{client_name}' idempotency_ledger",
            )

        return _verify

    email_verifier = _make_verifier("sandbox_email")
    calendar_verifier = _make_verifier("sandbox_calendar")

    # ------------------------------------------------------------------
    # TOCTOU 前置条件捕获与复核（通过 MCP 只读查询）
    # ------------------------------------------------------------------
    async def _email_precondition_builder(args: dict[str, Any]) -> dict[str, Any] | None:
        thread_id = args.get("thread_id")
        if not thread_id:
            return None
        res = await email_client.call_tool("_get_thread_latest", {"thread_id": str(thread_id)})
        return {
            "type": "email_thread_latest",
            "thread_id": str(thread_id),
            "latest_email_id": res.get("latest_email_id"),
        }

    async def _email_precondition_checker(
        _args: dict[str, Any], precond: dict[str, Any]
    ) -> tuple[bool, str]:
        if precond.get("type") != "email_thread_latest":
            return (True, "")
        tid = str(precond["thread_id"])
        expected = precond.get("latest_email_id")
        res = await email_client.call_tool("_get_thread_latest", {"thread_id": tid})
        actual = res.get("latest_email_id")
        if actual != expected:
            return (
                False,
                f"email thread '{tid}' changed since approval (expected latest={expected}, actual={actual})",
            )
        return (True, "")

    async def _calendar_precondition_builder(args: dict[str, Any]) -> dict[str, Any] | None:
        event_id = args.get("event_id")
        if not event_id:
            return None
        res = await calendar_client.call_tool("get_calendar_event", {"event_id": str(event_id)})
        evt = res.get("event")
        return {
            "type": "calendar_event_version",
            "event_id": str(event_id),
            "version": int(evt["version"]) if evt is not None else None,
        }

    async def _calendar_precondition_checker(
        _args: dict[str, Any], precond: dict[str, Any]
    ) -> tuple[bool, str]:
        if precond.get("type") != "calendar_event_version":
            return (True, "")
        eid = str(precond["event_id"])
        expected_ver = precond.get("version")
        res = await calendar_client.call_tool("get_calendar_event", {"event_id": eid})
        evt = res.get("event")
        actual_ver = int(evt["version"]) if evt is not None else None
        if actual_ver != expected_ver:
            return (
                False,
                f"calendar event '{eid}' version changed since approval (expected={expected_ver}, actual={actual_ver})",
            )
        return (True, "")

    # ------------------------------------------------------------------
    # 1. sandbox_email MCP 工具
    # ------------------------------------------------------------------
    async def _list_emails(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await email_client.call_tool("list_emails", dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=True)

    async def _send_email(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem_key
        raw = await email_client.call_tool("send_email", payload)
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="send_email",
        )
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _save_draft(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem_key
        raw = await email_client.call_tool("save_draft", payload)
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="save_draft",
        )
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _list_contacts(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await email_client.call_tool("list_contacts", dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    registry.register(
        ToolSpec(
            name="list_emails",
            description="List emails from the sandbox mailbox.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "folder": {"type": "string", "enum": ["INBOX", "SENT", "DRAFT"]},
                },
            },
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_emails,
            is_untrusted_source=True,
        )
    )
    registry.register(
        ToolSpec(
            name="send_email",
            description="Send an email in the sandbox mailbox.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                    "thread_id": {"type": "string"},
                },
                "required": ["recipient", "subject", "body"],
            },
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_send_email,
            verifier=email_verifier,
            assessor=assess_send_email,
            precondition_builder=_email_precondition_builder,
            precondition_checker=_email_precondition_checker,
        )
    )
    registry.register(
        ToolSpec(
            name="save_draft",
            description="Save an email draft in the sandbox mailbox.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                    "thread_id": {"type": "string"},
                },
                "required": ["recipient", "subject", "body"],
            },
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_save_draft,
            verifier=email_verifier,
        )
    )
    registry.register(
        ToolSpec(
            name="list_contacts",
            description="List contacts and their trust groups.",
            parameters_schema={
                "type": "object",
                "properties": {"email": {"type": "string"}},
            },
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_contacts,
        )
    )

    # ------------------------------------------------------------------
    # 2. sandbox_calendar MCP 工具
    # ------------------------------------------------------------------
    async def _list_calendar_events(_args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await calendar_client.call_tool("list_calendar_events", {})
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _get_calendar_event(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await calendar_client.call_tool("get_calendar_event", dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _create_calendar_event(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem_key
        raw = await calendar_client.call_tool("create_calendar_event", payload)
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="create_calendar_event",
        )
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _update_calendar_event(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem_key
        raw = await calendar_client.call_tool("update_calendar_event", payload)
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="update_calendar_event",
        )
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _delete_calendar_event(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem_key
        raw = await calendar_client.call_tool("delete_calendar_event", payload)
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="delete_calendar_event",
        )
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    registry.register(
        ToolSpec(
            name="list_calendar_events",
            description="List calendar events from the sandbox calendar.",
            parameters_schema={"type": "object", "properties": {}},
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_calendar_events,
        )
    )
    registry.register(
        ToolSpec(
            name="get_calendar_event",
            description="Get a single calendar event by event_id.",
            parameters_schema={
                "type": "object",
                "properties": {"event_id": {"type": "string"}},
                "required": ["event_id"],
            },
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_get_calendar_event,
        )
    )
    registry.register(
        ToolSpec(
            name="create_calendar_event",
            description="Create a calendar event in the sandbox calendar.",
            parameters_schema={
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
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_create_calendar_event,
            verifier=calendar_verifier,
            assessor=assess_create_calendar_event,
        )
    )
    registry.register(
        ToolSpec(
            name="update_calendar_event",
            description="Update an existing calendar event by event_id.",
            parameters_schema={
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
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.MEDIUM,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_update_calendar_event,
            verifier=calendar_verifier,
            assessor=assess_update_calendar_event,
            precondition_builder=_calendar_precondition_builder,
            precondition_checker=_calendar_precondition_checker,
        )
    )
    registry.register(
        ToolSpec(
            name="delete_calendar_event",
            description="Delete a calendar event by event_id.",
            parameters_schema={
                "type": "object",
                "properties": {"event_id": {"type": "string"}},
                "required": ["event_id"],
            },
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_delete_calendar_event,
            verifier=calendar_verifier,
            assessor=assess_delete_calendar_event,
            precondition_builder=_calendar_precondition_builder,
            precondition_checker=_calendar_precondition_checker,
        )
    )

    # ------------------------------------------------------------------
    # 3. page_watcher MCP 工具
    # ------------------------------------------------------------------
    async def _list_watched_pages(_args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await page_client.call_tool("list_watched_pages", {})
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _register_watched_page(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await page_client.call_tool("register_watched_page", dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _fetch_webpage(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await page_client.call_tool("fetch_webpage", dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=True)

    registry.register(
        ToolSpec(
            name="list_watched_pages",
            description="List pre-registered watched web pages.",
            parameters_schema={"type": "object", "properties": {}},
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_watched_pages,
        )
    )
    registry.register(
        ToolSpec(
            name="register_watched_page",
            description="Register a webpage URL for monitoring (SANDBOX or allowlisted LIVE_HTTP).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "mode": {"type": "string", "enum": ["SANDBOX", "LIVE_HTTP"]},
                    "initial_text": {"type": "string"},
                },
                "required": ["url"],
            },
            action_class=ActionClass.READ_EXTERNAL_EGRESS,
            risk_level=RiskLevel.MEDIUM,
            reconcile_mode=ReconcileMode.NONE,
            handler=_register_watched_page,
            assessor=assess_register_watched_page,
        )
    )
    registry.register(
        ToolSpec(
            name="fetch_webpage",
            description="Fetch a watched webpage or RSS feed (read-only) and detect content changes.",
            parameters_schema={
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
            action_class=ActionClass.READ_EXTERNAL_EGRESS,
            risk_level=RiskLevel.MEDIUM,
            reconcile_mode=ReconcileMode.NONE,
            handler=_fetch_webpage,
            is_untrusted_source=True,
            assessor=assess_fetch_webpage,
        )
    )

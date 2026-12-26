"""基于 sandbox.db 与 idempotency_ledger 的沙箱 CRUD 工具（Week 1）。

在 Week 2 中，这些处理函数将前置到 stdio MCP 子进程以及完整的 2x4 策略/参数溯源中间件之后。
保持 idempotency_ledger 对账契约不变，可确保持久化运行时零重写。
"""

from __future__ import annotations

from typing import Any

from personal_agent.db.models import ActionClass, RiskLevel
from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.runtime.fault_injection import CrashPoint, FaultInjector
from personal_agent.tools.policy import (
    assess_create_calendar_event,
    assess_delete_calendar_event,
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


def register_sandbox_tools(
    registry: ToolRegistry,
    sandbox: SandboxStore,
    *,
    fault_injector: FaultInjector | None = None,
    default_sender: str = "me@example.com",
) -> None:
    """注册带账本 verify() 对账能力的沙箱邮件与日历 CRUD 工具。"""
    injector = fault_injector or FaultInjector(None)

    async def _ledger_verifier(idempotency_key: str) -> ReconcileResult:
        found = await sandbox.lookup_idempotency(idempotency_key)
        if found is not None:
            return ReconcileResult(
                outcome=ReconcileOutcome.ALREADY_COMMITTED,
                result=found,
                reason="Found committed entry in sandbox.idempotency_ledger",
            )
        return ReconcileResult(
            outcome=ReconcileOutcome.NOT_EXECUTED,
            result=None,
            reason="Not present in sandbox.idempotency_ledger",
        )

    async def _list_emails(args: dict[str, Any], _idem_key: str) -> ToolExecutionResult:
        folder = args.get("folder")
        emails = await sandbox.list_emails(folder=folder)
        return ToolExecutionResult(
            raw_result={"emails": emails, "count": len(emails)},
            is_untrusted_source=True,
        )

    async def _send_email(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        res = await sandbox.send_email(
            idempotency_key=idem_key,
            sender=args.get("sender", default_sender),
            recipient=str(args["recipient"]),
            subject=str(args["subject"]),
            body=str(args["body"]),
            thread_id=args.get("thread_id"),
        )
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="send_email",
        )
        return ToolExecutionResult(raw_result=res, is_untrusted_source=False)

    async def _list_calendar_events(_args: dict[str, Any], _idem_key: str) -> ToolExecutionResult:
        events = await sandbox.list_calendar_events()
        return ToolExecutionResult(
            raw_result={"events": events, "count": len(events)},
            is_untrusted_source=False,
        )

    async def _create_calendar_event(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        res = await sandbox.create_calendar_event(
            idempotency_key=idem_key,
            title=str(args["title"]),
            start_time=str(args["start_time"]),
            end_time=str(args["end_time"]),
            attendees=list(args.get("attendees", [])),
            notes=str(args.get("notes", "")),
        )
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="create_calendar_event",
        )
        return ToolExecutionResult(raw_result=res, is_untrusted_source=False)

    async def _update_calendar_event(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        res = await sandbox.update_calendar_event(
            idempotency_key=idem_key,
            event_id=str(args["event_id"]),
            title=args.get("title"),
            start_time=args.get("start_time"),
            end_time=args.get("end_time"),
            attendees=args.get("attendees"),
            notes=args.get("notes"),
        )
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="update_calendar_event",
        )
        return ToolExecutionResult(raw_result=res, is_untrusted_source=False)

    async def _delete_calendar_event(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
        res = await sandbox.delete_calendar_event(
            idempotency_key=idem_key,
            event_id=str(args["event_id"]),
        )
        injector.maybe_crash(
            CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
            tool_name="delete_calendar_event",
        )
        return ToolExecutionResult(raw_result=res, is_untrusted_source=False)

    async def _email_precondition_builder(args: dict[str, Any]) -> dict[str, Any] | None:
        thread_id = args.get("thread_id")
        if not thread_id:
            return None
        latest_id = await sandbox.get_thread_latest_email_id(str(thread_id))
        return {
            "type": "email_thread_latest",
            "thread_id": str(thread_id),
            "latest_email_id": latest_id,
        }

    async def _email_precondition_checker(
        _args: dict[str, Any], precond: dict[str, Any]
    ) -> tuple[bool, str]:
        if precond.get("type") != "email_thread_latest":
            return (True, "")
        tid = str(precond["thread_id"])
        expected = precond.get("latest_email_id")
        actual = await sandbox.get_thread_latest_email_id(tid)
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
        evt = await sandbox.get_calendar_event(str(event_id))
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
        evt = await sandbox.get_calendar_event(eid)
        actual_ver = int(evt["version"]) if evt is not None else None
        if actual_ver != expected_ver:
            return (
                False,
                f"calendar event '{eid}' version changed since approval (expected={expected_ver}, actual={actual_ver})",
            )
        return (True, "")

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
            verifier=_ledger_verifier,
            assessor=assess_send_email,
            precondition_builder=_email_precondition_builder,
            precondition_checker=_email_precondition_checker,
        )
    )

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
            verifier=_ledger_verifier,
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
            verifier=_ledger_verifier,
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
                "properties": {
                    "event_id": {"type": "string"},
                },
                "required": ["event_id"],
            },
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_delete_calendar_event,
            verifier=_ledger_verifier,
            assessor=assess_delete_calendar_event,
            precondition_builder=_calendar_precondition_builder,
            precondition_checker=_calendar_precondition_checker,
        )
    )

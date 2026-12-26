"""供真实 os._exit(137) 崩溃注入测试使用的独立 Worker 子进程入口。"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from personal_agent.agent import ControlLoop
from personal_agent.db import (
    ActionClass,
    ConfigSnapshot,
    PolicyMode,
    RiskLevel,
    RuntimeStore,
    SandboxStore,
    SingleWriterSQLite,
)
from personal_agent.db.models import LLMResponse, ToolCallSpec
from personal_agent.runtime import AgentWorker, CrashPoint, FaultInjector
from personal_agent.tools import (
    ReconcileMode,
    ToolExecutionResult,
    ToolRegistry,
    ToolSpec,
    build_default_mcp_manager,
    register_mcp_tools,
    register_sandbox_tools,
)


class ScenarioLLM:
    """无状态的场景驱动模拟 LLM，根据消息历史决定输出。"""

    def __init__(self, scenario: str) -> None:
        self.scenario = scenario

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        has_tool_result = any(m.get("role") == "tool" for m in messages)
        if has_tool_result:
            return LLMResponse(
                content=f"Scenario {self.scenario} completed.",
                tool_calls=[],
                prompt_tokens=60,
                completion_tokens=15,
                total_tokens=75,
                raw_model=config.model,
            )

        if self.scenario == "insert_email":
            calls = [
                ToolCallSpec(
                    id="tc_email_1",
                    name="send_email",
                    arguments={
                        "recipient": "alice@example.com",
                        "subject": "Crash test",
                        "body": "Must arrive strictly once",
                    },
                )
            ]
        elif self.scenario == "update_calendar":
            calls = [
                ToolCallSpec(
                    id="tc_upd_1",
                    name="update_calendar_event",
                    arguments={
                        "event_id": "evt_target",
                        "title": "Updated Once",
                    },
                )
            ]
        elif self.scenario == "delete_calendar":
            calls = [
                ToolCallSpec(
                    id="tc_del_1",
                    name="delete_calendar_event",
                    arguments={"event_id": "evt_target"},
                )
            ]
        elif self.scenario == "parallel_batch":
            calls = [
                ToolCallSpec(
                    id="tc_p1",
                    name="send_email",
                    arguments={
                        "recipient": "alice@example.com",
                        "subject": "Batch 1",
                        "body": "First in parallel batch",
                    },
                ),
                ToolCallSpec(
                    id="tc_p2",
                    name="create_calendar_event",
                    arguments={
                        "title": "Batch 2 Meeting",
                        "start_time": "2026-12-28T10:00:00Z",
                        "end_time": "2026-12-28T11:00:00Z",
                    },
                ),
            ]
        elif self.scenario == "manual_smtp":
            calls = [
                ToolCallSpec(
                    id="tc_smtp_1",
                    name="raw_smtp_send",
                    arguments={"recipient": "external@corp.example"},
                )
            ]
        else:
            raise ValueError(f"Unknown scenario: {self.scenario}")

        return LLMResponse(
            content=None,
            tool_calls=calls,
            prompt_tokens=50,
            completion_tokens=30,
            total_tokens=80,
            raw_model=config.model,
        )


async def _main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime-db", required=True)
    parser.add_argument("--sandbox-db", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--worker-id", required=True)
    parser.add_argument("--lease-ttl", type=float, default=0.2)
    parser.add_argument("--use-mcp", action="store_true")
    parser.add_argument("--mcp-pid-file", default="")
    args = parser.parse_args()

    injector = FaultInjector.from_env()
    rt_db = SingleWriterSQLite(args.runtime_db)
    sb_db = SingleWriterSQLite(args.sandbox_db)
    store = RuntimeStore(rt_db)
    sandbox = SandboxStore(sb_db)
    mcp_manager = None
    try:
        await store.init_schema()
        await sandbox.init_schema()

        registry = ToolRegistry()
        if args.use_mcp:
            mcp_manager = build_default_mcp_manager(args.sandbox_db)
            await mcp_manager.start_all()
            if args.mcp_pid_file:
                Path(args.mcp_pid_file).write_text(
                    json.dumps(mcp_manager.active_pids()),
                    encoding="utf-8",
                )
            register_mcp_tools(registry, mcp_manager, fault_injector=injector)
        else:
            register_sandbox_tools(registry, sandbox, fault_injector=injector)

        # 为 manual_smtp 崩溃场景注册一个不可逆的 MANUAL 对账工具。
        async def _raw_smtp(tool_args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
            # 直接写入 emails 而不写 idempotency_ledger，以模拟原生 SMTP 发送。
            res = await sandbox.seed_email(
                sender="me@example.com",
                recipient=str(tool_args["recipient"]),
                subject="Raw SMTP",
                body=f"key={idem_key}",
                folder="SENT",
            )
            injector.maybe_crash(
                CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
                tool_name="raw_smtp_send",
            )
            return ToolExecutionResult(raw_result={"sent": True, "email_id": res["id"]})

        registry.register(
            ToolSpec(
                name="raw_smtp_send",
                description="Raw SMTP without verify endpoint",
                parameters_schema={"type": "object", "properties": {"recipient": {"type": "string"}}},
                action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                risk_level=RiskLevel.HIGH,
                reconcile_mode=ReconcileMode.MANUAL,
                handler=_raw_smtp,
            )
        )

        loop = ControlLoop(
            store=store,
            llm_client=ScenarioLLM(args.scenario),
            tool_registry=registry,
            policy_mode=PolicyMode.NONE,
            fault_injector=injector,
            lease_ttl_seconds=args.lease_ttl,
            heartbeat_interval_seconds=max(0.05, args.lease_ttl / 3.0),
        )
        worker = AgentWorker(
            store=store,
            control_loop=loop,
            worker_id=args.worker_id,
            lease_ttl_seconds=args.lease_ttl,
        )
        result = await worker.run_once()
        if result is None:
            return 2
        return 0
    finally:
        if mcp_manager is not None:
            await mcp_manager.close_all()
        rt_db.close()
        sb_db.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))

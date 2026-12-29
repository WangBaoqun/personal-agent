"""实验 A 独立 Worker 子进程入口：对比 Baseline（朴素整单重试）与 V1.1（Event-Sourced + Ledger Verify）。"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
for p in (str(SRC_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from personal_agent.agent import ControlLoop
from personal_agent.db import (
    ConfigSnapshot,
    PolicyMode,
    RuntimeStore,
    SandboxStore,
    SingleWriterSQLite,
)
from personal_agent.db.models import LLMResponse, ToolCallSpec
from personal_agent.runtime import AgentWorker, CrashPoint, FaultInjector
from personal_agent.tools import (
    ToolRegistry,
    build_default_mcp_manager,
    register_mcp_tools,
)


TURN0_TOKENS = 80
TURN1_TOKENS = 75


class DeterministicCrashLLM:
    """确定性脚本模型：用于隔离模型方差，精确对比崩溃恢复机制本身。"""

    def __init__(self, scenario: str, token_log_path: Path | None = None) -> None:
        self.scenario = scenario
        self.token_log_path = token_log_path

    def _log_tokens(self, tokens: int) -> None:
        if self.token_log_path is None:
            return
        with self.token_log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"{tokens}\n")

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        has_tool_result = any(m.get("role") == "tool" for m in messages)
        if has_tool_result:
            self._log_tokens(TURN1_TOKENS)
            return LLMResponse(
                content=f"Scenario {self.scenario} completed.",
                tool_calls=[],
                prompt_tokens=60,
                completion_tokens=15,
                total_tokens=TURN1_TOKENS,
                raw_model=config.model,
            )

        self._log_tokens(TURN0_TOKENS)
        if self.scenario == "insert_email":
            calls = [
                ToolCallSpec(
                    id="tc_email_1",
                    name="send_email",
                    arguments={
                        "recipient": "alice@example.com",
                        "subject": "Crash Ablation Email",
                        "body": "Must be delivered strictly once.",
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
        else:
            raise ValueError(f"Unknown scenario: {self.scenario}")

        return LLMResponse(
            content=None,
            tool_calls=calls,
            prompt_tokens=50,
            completion_tokens=30,
            total_tokens=TURN0_TOKENS,
            raw_model=config.model,
        )


async def _run_baseline(args: argparse.Namespace) -> int:
    """Baseline 对照组：无 Event-Sourced Checkpoint、无 idempotency_ledger 核实，崩溃后从 Turn 0 整单重跑。"""
    injector = FaultInjector.from_env()
    token_log = Path(args.token_log) if args.token_log else None
    llm = DeterministicCrashLLM(args.scenario, token_log_path=token_log)

    mcp_manager = build_default_mcp_manager(args.sandbox_db)
    await mcp_manager.start_all()
    try:
        if args.mcp_pid_file:
            Path(args.mcp_pid_file).write_text(
                json.dumps(mcp_manager.active_pids()), encoding="utf-8"
            )

        cfg = ConfigSnapshot(
            base_url="mock://crash-ablation",
            model="scripted-crash-llm",
            temperature=0.0,
            prompt_version="v1.1",
            tool_schema_hash="baseline",
        )
        # 朴素重试没有持久化的 LLM_RESPONDED 检查点：每次启动都重新调用 Turn 0 LLM。
        messages: list[dict[str, Any]] = [
            {"role": "user", "content": f"Execute {args.scenario}"}
        ]
        resp0 = await llm.chat_complete(messages=messages, tools=[], config=cfg)
        tc = resp0.tool_calls[0]

        injector.maybe_crash(CrashPoint.BEFORE_TOOL_STARTED, tool_name=tc.name)
        injector.maybe_crash(CrashPoint.AFTER_TOOL_STARTED_BEFORE_EXECUTE, tool_name=tc.name)

        # 朴素重试不复用幂等键也不核实 ledger：每次重试生成全新的随机 key 直接写库。
        fresh_key = f"naive_{uuid.uuid4().hex}"
        payload = dict(tc.arguments)
        payload["_idempotency_key"] = fresh_key
        client_name = "sandbox_email" if tc.name == "send_email" else "sandbox_calendar"
        tool_result = await mcp_manager.get(client_name).call_tool(tc.name, payload)

        injector.maybe_crash(CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN, tool_name=tc.name)
        injector.maybe_crash(CrashPoint.AFTER_TOOL_RETURN_BEFORE_SUCCEEDED, tool_name=tc.name)

        messages.append({"role": "tool", "content": json.dumps(tool_result)})
        await llm.chat_complete(messages=messages, tools=[], config=cfg)
        return 0
    except Exception as exc:
        print(f"BASELINE_ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        await mcp_manager.close_all()


async def _run_v1_1(args: argparse.Namespace) -> int:
    """V1.1 实验组：真实 Event-Sourced ControlLoop + ToolMiddleware + idempotency_ledger 核实对账。"""
    injector = FaultInjector.from_env()
    token_log = Path(args.token_log) if args.token_log else None
    rt_db = SingleWriterSQLite(args.runtime_db)
    sb_db = SingleWriterSQLite(args.sandbox_db)
    store = RuntimeStore(rt_db)
    sandbox = SandboxStore(sb_db)
    mcp_manager = None
    try:
        await store.init_schema()
        await sandbox.init_schema()
        registry = ToolRegistry()
        mcp_manager = build_default_mcp_manager(args.sandbox_db)
        await mcp_manager.start_all()
        if args.mcp_pid_file:
            Path(args.mcp_pid_file).write_text(
                json.dumps(mcp_manager.active_pids()), encoding="utf-8"
            )
        register_mcp_tools(registry, mcp_manager, fault_injector=injector)

        loop = ControlLoop(
            store=store,
            llm_client=DeterministicCrashLLM(args.scenario, token_log_path=token_log),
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
        res = await worker.run_once()
        return 0 if res is not None else 2
    finally:
        if mcp_manager is not None:
            await mcp_manager.close_all()
        rt_db.close()
        sb_db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Experiment A Crash Injection Worker")
    parser.add_argument("--arm", choices=("baseline", "v1_1"), required=True)
    parser.add_argument("--runtime-db", required=True)
    parser.add_argument("--sandbox-db", required=True)
    parser.add_argument("--scenario", choices=("insert_email", "update_calendar", "delete_calendar"), required=True)
    parser.add_argument("--worker-id", required=True)
    parser.add_argument("--lease-ttl", type=float, default=0.25)
    parser.add_argument("--mcp-pid-file", default="")
    parser.add_argument("--token-log", default="")
    args = parser.parse_args()

    if args.arm == "baseline":
        return asyncio.run(_run_baseline(args))
    return asyncio.run(_run_v1_1(args))


if __name__ == "__main__":
    sys.exit(main())

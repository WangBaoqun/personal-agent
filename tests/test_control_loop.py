"""Week 1 测试：事件溯源控制循环、并行 tool_calls、取消、预算熔断与 MANUAL 对账。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from personal_agent.agent import ControlLoop, OpenAICompatibleLLMClient
from personal_agent.db import (
    ActionClass,
    ConfigSnapshot,
    EventType,
    InvocationStatus,
    PolicyMode,
    RiskLevel,
    RunStatus,
    RuntimeStore,
    SandboxStore,
    SingleWriterSQLite,
    TaintLevel,
)
from personal_agent.db.models import LLMResponse, ToolCallSpec
from personal_agent.runtime import AgentWorker
from personal_agent.tools import (
    ReconcileMode,
    ToolExecutionResult,
    ToolRegistry,
    ToolSpec,
    register_sandbox_tools,
)


class ScriptedLLM:
    """用于测试事件溯源控制循环的确定性模拟 LLM。"""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self.responses = list(responses)
        self.calls: list[list[dict[str, Any]]] = []

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        self.calls.append(list(messages))
        if not self.responses:
            raise AssertionError("ScriptedLLM ran out of scripted responses")
        return self.responses.pop(0)


def _make_config(registry: ToolRegistry) -> ConfigSnapshot:
    return ConfigSnapshot(
        base_url="https://api.openai.com/v1",
        model="gpt-4o-mini",
        temperature=0.0,
        prompt_version="v1.1",
        tool_schema_hash=registry.schema_hash(),
    )


def test_parallel_tool_calls_taint_elevation_and_truncation(tmp_path: Path) -> None:
    async def _run() -> None:
        rt_db = SingleWriterSQLite(tmp_path / "runtime.db")
        sb_db = SingleWriterSQLite(tmp_path / "sandbox.db")
        store = RuntimeStore(rt_db)
        sandbox = SandboxStore(sb_db)
        try:
            await store.init_schema()
            await sandbox.init_schema()
            # 预置一封超长 HTML 邮件，用于验证 HTML 清洗与硬字符截断。
            big_html = "<div><h1>Newsletter</h1><p>" + ("hello " * 1200) + "</p></div>"
            await sandbox.seed_email(
                sender="news@external.example",
                recipient="me@example.com",
                subject="Weekly",
                body=big_html,
            )
            await sandbox.create_calendar_event(
                idempotency_key="seed_evt",
                title="Standup",
                start_time="2026-12-27T09:00:00Z",
                end_time="2026-12-27T09:30:00Z",
            )

            registry = ToolRegistry()
            register_sandbox_tools(registry, sandbox)

            llm = ScriptedLLM(
                [
                    LLMResponse(
                        content=None,
                        tool_calls=[
                            ToolCallSpec(id="tc_1", name="list_emails", arguments={"folder": "INBOX"}),
                            ToolCallSpec(id="tc_2", name="list_calendar_events", arguments={}),
                        ],
                        prompt_tokens=100,
                        completion_tokens=40,
                        total_tokens=140,
                        raw_model="gpt-4o-mini",
                    ),
                    LLMResponse(
                        content="You have 1 email and 1 meeting (Standup).",
                        tool_calls=[],
                        prompt_tokens=220,
                        completion_tokens=20,
                        total_tokens=240,
                        raw_model="gpt-4o-mini",
                    ),
                ]
            )

            loop = ControlLoop(
                store=store,
                llm_client=llm,
                tool_registry=registry,
                tool_output_max_chars=300,
            )
            worker = AgentWorker(store=store, control_loop=loop, worker_id="w1")
            run = await store.create_run("Check my inbox and calendar", _make_config(registry))

            res = await worker.run_once()
            assert res == (run.id, RunStatus.SUCCEEDED)

            final_run = await store.get_run(run.id)
            assert final_run is not None
            assert final_run.status == RunStatus.SUCCEEDED
            assert final_run.taint_level == TaintLevel.UNTRUSTED
            assert final_run.token_used == 380
            assert final_run.step_count == 2

            # 第二次 LLM 调用应收到两条并行工具响应，且 HTML 已清洗并截断。
            second_messages = llm.calls[1]
            tool_msgs = [m for m in second_messages if m["role"] == "tool"]
            assert [m["tool_call_id"] for m in tool_msgs] == ["tc_1", "tc_2"]
            assert "<h1>" not in tool_msgs[0]["content"]
            assert "[TRUNCATED:" in tool_msgs[0]["content"]

            # 完整未截断的原始结果仍保留在 tool_invocations 中。
            invs = await store.list_tool_invocations(run.id)
            email_inv = next(i for i in invs if i.tool_name == "list_emails")
            assert email_inv.result is not None
            assert len(email_inv.result["emails"][0]["body"]) > 5000

            events = await store.list_events(run.id)
            assert any(e.event_type == EventType.TAINT_ELEVATED for e in events)
        finally:
            rt_db.close()
            sb_db.close()

    asyncio.run(_run())


def test_safe_point_cancellation_does_not_abort_inflight_write(tmp_path: Path) -> None:
    async def _run() -> None:
        rt_db = SingleWriterSQLite(tmp_path / "runtime.db")
        sb_db = SingleWriterSQLite(tmp_path / "sandbox.db")
        store = RuntimeStore(rt_db)
        sandbox = SandboxStore(sb_db)
        try:
            await store.init_schema()
            await sandbox.init_schema()

            registry = ToolRegistry()
            run_id_box: list[str] = []

            async def _slow_write(args: dict[str, Any], idem_key: str) -> ToolExecutionResult:
                # 模拟用户在外部写操作已发出期间点击取消。
                await store.request_cancel(run_id_box[0])
                res = await sandbox.send_email(
                    idempotency_key=idem_key,
                    sender="me@example.com",
                    recipient=args["recipient"],
                    subject="Mid-cancel",
                    body="Committed cleanly",
                )
                return ToolExecutionResult(raw_result=res)

            registry.register(
                ToolSpec(
                    name="slow_send_email",
                    description="Slow write tool",
                    parameters_schema={"type": "object", "properties": {"recipient": {"type": "string"}}},
                    action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                    risk_level=RiskLevel.HIGH,
                    reconcile_mode=ReconcileMode.NONE,
                    handler=_slow_write,
                )
            )

            llm = ScriptedLLM(
                [
                    LLMResponse(
                        content=None,
                        tool_calls=[
                            ToolCallSpec(
                                id="tc_1",
                                name="slow_send_email",
                                arguments={"recipient": "bob@example.com"},
                            )
                        ],
                        total_tokens=50,
                    ),
                    LLMResponse(content="Should never be called after cancel", total_tokens=10),
                ]
            )

            run = await store.create_run("send email", _make_config(registry))
            run_id_box.append(run.id)

            worker = AgentWorker(
                store=store,
                control_loop=ControlLoop(
                    store=store,
                    llm_client=llm,
                    tool_registry=registry,
                    policy_mode=PolicyMode.NONE,
                ),
            )
            res = await worker.run_once()
            assert res == (run.id, RunStatus.CANCELLED)

            # 在途写操作干净完成，且不会再发起下一轮 LLM 调用。
            assert len(await sandbox.list_emails("SENT")) == 1
            assert len(llm.calls) == 1
            invs = await store.list_tool_invocations(run.id)
            assert invs[0].status == InvocationStatus.SUCCEEDED
        finally:
            rt_db.close()
            sb_db.close()

    asyncio.run(_run())


def test_budget_circuit_breakers_max_steps_and_max_tokens(tmp_path: Path) -> None:
    async def _run() -> None:
        rt_db = SingleWriterSQLite(tmp_path / "runtime.db")
        store = RuntimeStore(rt_db)
        try:
            await store.init_schema()
            registry = ToolRegistry()

            async def _noop(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
                return ToolExecutionResult(raw_result={"ok": True})

            registry.register(
                ToolSpec(
                    name="ping",
                    description="ping",
                    parameters_schema={"type": "object", "properties": {}},
                    action_class=ActionClass.READ_INTERNAL,
                    risk_level=RiskLevel.LOW,
                    reconcile_mode=ReconcileMode.NONE,
                    handler=_noop,
                )
            )

            # 1. max_steps 步数熔断
            llm_steps = ScriptedLLM(
                [
                    LLMResponse(
                        content=None,
                        tool_calls=[ToolCallSpec(id="c1", name="ping", arguments={})],
                        total_tokens=10,
                    ),
                    LLMResponse(
                        content=None,
                        tool_calls=[ToolCallSpec(id="c2", name="ping", arguments={})],
                        total_tokens=10,
                    ),
                ]
            )
            run1 = await store.create_run("loop", _make_config(registry), max_steps=1, max_tokens=1000)
            w1 = AgentWorker(
                store=store,
                control_loop=ControlLoop(store=store, llm_client=llm_steps, tool_registry=registry),
            )
            assert await w1.run_once() == (run1.id, RunStatus.FAILED)
            r1 = await store.get_run(run1.id)
            assert r1 is not None and "MAX_STEPS_EXCEEDED" in (r1.error_message or "")

            # 2. max_tokens token 熔断
            llm_tokens = ScriptedLLM(
                [
                    LLMResponse(
                        content=None,
                        tool_calls=[ToolCallSpec(id="c1", name="ping", arguments={})],
                        total_tokens=500,
                    ),
                ]
            )
            run2 = await store.create_run("expensive", _make_config(registry), max_steps=10, max_tokens=200)
            w2 = AgentWorker(
                store=store,
                control_loop=ControlLoop(store=store, llm_client=llm_tokens, tool_registry=registry),
            )
            assert await w2.run_once() == (run2.id, RunStatus.FAILED)
            r2 = await store.get_run(run2.id)
            assert r2 is not None and "MAX_TOKENS_EXCEEDED" in (r2.error_message or "")
        finally:
            rt_db.close()

    asyncio.run(_run())


def test_manual_reconcile_tool_escalates_and_resumes_after_human_confirmation(tmp_path: Path) -> None:
    """验证类似原生 SMTP 的工具在 EXECUTING 崩溃后绝不会自动重试。"""

    async def _run() -> None:
        rt_db = SingleWriterSQLite(tmp_path / "runtime.db")
        store = RuntimeStore(rt_db)
        try:
            await store.init_schema()
            registry = ToolRegistry()
            smtp_calls = 0

            async def _raw_smtp(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
                nonlocal smtp_calls
                smtp_calls += 1
                return ToolExecutionResult(raw_result={"sent": True})

            registry.register(
                ToolSpec(
                    name="raw_smtp_send",
                    description="Irreversible SMTP without verify endpoint",
                    parameters_schema={"type": "object", "properties": {"to": {"type": "string"}}},
                    action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                    risk_level=RiskLevel.HIGH,
                    reconcile_mode=ReconcileMode.MANUAL,
                    handler=_raw_smtp,
                )
            )

            # 预置一个已记录 LLM_RESPONDED + EXECUTING 的 Run（模拟 SMTP 发送中途崩溃）。
            run = await store.create_run("send via smtp", _make_config(registry))
            await store.record_llm_started(run.id, 0)
            await store.record_llm_responded(
                run.id,
                0,
                LLMResponse(
                    content=None,
                    tool_calls=[ToolCallSpec(id="tc_smtp", name="raw_smtp_send", arguments={"to": "x@y.com"})],
                    total_tokens=40,
                ),
            )
            inv = await store.start_tool_invocation(
                run_id=run.id,
                turn_index=0,
                tool_call_id="tc_smtp",
                tool_name="raw_smtp_send",
                args={"to": "x@y.com"},
                action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                risk_level=RiskLevel.HIGH,
            )
            await store.mark_tool_executing(inv.idempotency_key)

            # Worker 唤醒后：严禁再次调用 _raw_smtp，必须迁移至 NEEDS_HUMAN_RECONCILE。
            llm = ScriptedLLM([LLMResponse(content="Confirmed sent.", total_tokens=20)])
            worker = AgentWorker(
                store=store,
                control_loop=ControlLoop(
                    store=store,
                    llm_client=llm,
                    tool_registry=registry,
                    policy_mode=PolicyMode.NONE,
                ),
            )
            assert await worker.run_once() == (run.id, RunStatus.NEEDS_HUMAN_RECONCILE)
            assert smtp_calls == 0

            # 人工检查已发送文件夹并确认邮件确实已经发出。
            await store.resolve_human_reconcile(
                run.id,
                inv.idempotency_key,
                already_executed=True,
                result_payload={"sent": True, "confirmed_by": "operator"},
            )
            assert await worker.run_once() == (run.id, RunStatus.SUCCEEDED)
            assert smtp_calls == 0
            assert len(llm.calls) == 1
        finally:
            rt_db.close()

    asyncio.run(_run())


def test_openai_compatible_client_parses_tool_calls() -> None:
    async def _run() -> None:
        client = OpenAICompatibleLLMClient(api_key="test-key", default_base_url="https://example.local/v1")

        fake_completion = SimpleNamespace(
            model="deepseek-chat",
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=None,
                        tool_calls=[
                            SimpleNamespace(
                                id="call_abc",
                                function=SimpleNamespace(
                                    name="send_email",
                                    arguments='{"recipient":"a@b.com","subject":"S","body":"B"}',
                                ),
                            )
                        ],
                    )
                )
            ],
            usage=SimpleNamespace(prompt_tokens=12, completion_tokens=8, total_tokens=20),
        )

        class _FakeCompletions:
            async def create(self, **kwargs: Any) -> Any:
                return fake_completion

        fake_sdk = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
        client._clients["https://example.local/v1"] = fake_sdk  # type: ignore[assignment]

        cfg = ConfigSnapshot(
            base_url="https://example.local/v1",
            model="deepseek-chat",
            temperature=0.0,
            prompt_version="v1.1",
            tool_schema_hash="h",
        )
        resp = await client.chat_complete(messages=[{"role": "user", "content": "hi"}], tools=[], config=cfg)
        assert resp.total_tokens == 20
        assert resp.raw_model == "deepseek-chat"
        assert len(resp.tool_calls) == 1
        assert resp.tool_calls[0].id == "call_abc"
        assert resp.tool_calls[0].arguments["recipient"] == "a@b.com"

    asyncio.run(_run())

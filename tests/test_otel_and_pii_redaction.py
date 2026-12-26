"""测试 OpenTelemetry 全链路 trace_id 串联（HTTP -> Run -> Turn -> LLM -> MCP）与双层 PII 脱敏。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Status, StatusCode

from personal_agent.api.app import create_app
from personal_agent.config import Settings
from personal_agent.db.models import ConfigSnapshot, LLMResponse, RunStatus, ToolCallSpec
from personal_agent.observability import (
    configure_observability,
    get_tracer,
    safe_tool_span_attributes,
)


class ScriptedLLM:
    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls = 0

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        idx = self.calls
        self.calls += 1
        if idx < len(self._responses):
            return self._responses[idx]
        return LLMResponse(content="All done.", total_tokens=18, raw_model=config.model)


def test_pii_redacting_span_processor_strips_sensitive_keys_and_values() -> None:
    """验证双层防线：即便是误埋的敏感字段、事件属性或错误文本，导出前也会被彻底净化。"""
    exporter = InMemorySpanExporter()
    handle = configure_observability(custom_exporter=exporter, service_name="test-redaction")
    try:
        tracer = get_tracer("test.redaction")
        safe_attrs = safe_tool_span_attributes(
            "send_email",
            {
                "recipient": "vip.secret@private.corp",
                "subject": "Quarterly Salary Sheet",
                "body": "CONFIDENTIAL_SALARY_BODY_998877",
                "thread_id": "thr_safe_1",
            },
            result={"ok": True, "email_id": "mail_abc123"},
            result_chars=128,
        )
        assert "tool.body" not in safe_attrs
        assert "tool.subject" not in safe_attrs
        assert "tool.recipient" not in safe_attrs
        assert safe_attrs["tool.recipient_domain"] == "private.corp"
        assert safe_attrs["tool.body_length"] == len("CONFIDENTIAL_SALARY_BODY_998877")
        assert safe_attrs["tool.subject_length"] == len("Quarterly Salary Sheet")
        assert safe_attrs["tool.result_email_id"] == "mail_abc123"

        with tracer.start_as_current_span("synthetic.leak.attempt") as span:
            # 模拟开发者不小心把敏感字段塞进 Span 属性、事件与错误状态中
            span.set_attribute("mail.body", "LEAKED_EMAIL_BODY_111")
            span.set_attribute("mail.subject", "LEAKED_SUBJECT_222")
            span.set_attribute("debug.args_json", '{"recipient":"alice@secret.org"}')
            span.set_attribute("http.authorization", "Bearer super-secret-bearer")
            span.set_attribute(
                "diag.note",
                "Failed sending to bob.private@corp.io via https://host.example/hook?token=SECRET_Q_333 with sk-1234567890abcdef",
            )
            span.add_event(
                "debug_event",
                {
                    "body": "EVENT_LEAK_444",
                    "info": "Contact carol@corp.io",
                },
            )
            span.set_status(
                Status(
                    StatusCode.ERROR,
                    "Error emailing dave@corp.io with Bearer hidden-token-999",
                )
            )
    finally:
        handle.shutdown()

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    dumped = spans[0].to_json()

    # 绝对不能出现任何敏感正文、完整邮箱、URL query 或密钥
    for forbidden in (
        "LEAKED_EMAIL_BODY_111",
        "LEAKED_SUBJECT_222",
        "EVENT_LEAK_444",
        "alice@secret.org",
        "bob.private@corp.io",
        "carol@corp.io",
        "dave@corp.io",
        "SECRET_Q_333",
        "super-secret-bearer",
        "hidden-token-999",
        "sk-1234567890abcdef",
    ):
        assert forbidden not in dumped, f"PII leaked into exported span: {forbidden}"

    attrs = dict(spans[0].attributes or {})
    assert "mail.body" not in attrs
    assert "mail.subject" not in attrs
    assert "debug.args_json" not in attrs
    assert "http.authorization" not in attrs
    assert "[REDACTED_EMAIL]" in str(attrs.get("diag.note", ""))
    assert "[REDACTED_QUERY]" in str(attrs.get("diag.note", ""))
    assert "[REDACTED_KEY]" in str(attrs.get("diag.note", ""))


def test_end_to_end_trace_propagation_and_zero_pii_leak(tmp_path: Path) -> None:
    """验证 HTTP API -> Run -> Turn -> LLM -> Tool Middleware -> MCP 共享同一 trace_id 且零 PII 泄露。"""
    asyncio.run(_test_end_to_end_trace_propagation_and_zero_pii_leak(tmp_path))


async def _test_end_to_end_trace_propagation_and_zero_pii_leak(tmp_path: Path) -> None:
    exporter = InMemorySpanExporter()
    secret_inbox_body = "INBOX_CONFIDENTIAL_BODY_88421"
    secret_outbound_subject = "TOP_SECRET_SUBJECT_77312"
    secret_outbound_body = "OUTBOUND_SECRET_BODY_66209_DO_NOT_LOG"
    secret_recipient = "alice.private@trusted.test"
    bearer_token = "local-bearer-secret-55190"

    llm = ScriptedLLM(
        [
            LLMResponse(
                content=None,
                tool_calls=[
                    ToolCallSpec(
                        id="tc_read_inbox",
                        name="list_emails",
                        arguments={"folder": "INBOX"},
                    )
                ],
                prompt_tokens=25,
                completion_tokens=10,
                total_tokens=35,
                raw_model="mock-otel-model",
            ),
            LLMResponse(
                content=None,
                tool_calls=[
                    ToolCallSpec(
                        id="tc_send_trusted",
                        name="send_email",
                        arguments={
                            "recipient": secret_recipient,
                            "subject": secret_outbound_subject,
                            "body": secret_outbound_body,
                        },
                    )
                ],
                prompt_tokens=45,
                completion_tokens=20,
                total_tokens=65,
                raw_model="mock-otel-model",
            ),
            LLMResponse(
                content="Summary sent.",
                prompt_tokens=60,
                completion_tokens=12,
                total_tokens=72,
                raw_model="mock-otel-model",
            ),
        ]
    )

    settings = Settings(
        runtime_db_path=tmp_path / "runtime.db",
        sandbox_db_path=tmp_path / "sandbox.db",
        api_bearer_token=bearer_token,
        worker_poll_interval_seconds=0.05,
        scheduler_poll_interval_seconds=0.5,
    )
    app = create_app(
        settings=settings,
        llm_client=llm,
        otel_exporter=exporter,
        disable_background_workers=False,
    )

    async with app.router.lifespan_context(app):
        runtime = app.state.runtime
        await runtime.sandbox_store.upsert_contact(secret_recipient, "Alice", "TRUSTED_CONTACT")
        await runtime.sandbox_store.seed_email(
            sender="vendor@external.test",
            recipient="me@example.com",
            subject="Vendor Invoice 9921",
            body=secret_inbox_body,
            folder="INBOX",
        )

        transport = httpx.ASGITransport(app=app)
        auth_headers = {"Authorization": f"Bearer {bearer_token}"}
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.post(
                "/api/runs",
                json={"user_input": f"Check inbox and send a summary to {secret_recipient}"},
                headers=auth_headers,
            )
            assert resp.status_code == 201
            run_id = resp.json()["id"]

            for _ in range(100):
                detail = (await client.get(f"/api/runs/{run_id}", headers=auth_headers)).json()
                if detail["run"]["status"] == RunStatus.SUCCEEDED.value:
                    break
                await asyncio.sleep(0.05)
            else:
                raise AssertionError(f"Run did not succeed in time: {detail}")

    spans = exporter.get_finished_spans()
    assert spans

    # 找到 POST /api/runs 根 Span，并验证整条异步链路共享同一个 trace_id
    http_create_spans = [s for s in spans if s.name == "HTTP POST /api/runs"]
    assert len(http_create_spans) == 1
    root_trace_id = http_create_spans[0].context.trace_id

    run_spans = [s for s in spans if s.name == "agent.run"]
    turn_spans = [s for s in spans if s.name == "agent.turn"]
    llm_spans = [s for s in spans if s.name == "llm.chat_complete"]
    tool_spans = [s for s in spans if s.name == "tool.call"]
    mcp_send_spans = [s for s in spans if s.name == "mcp.call_tool/sandbox_email/send_email"]

    assert len(run_spans) == 1
    assert len(turn_spans) >= 2
    assert len(llm_spans) == 3
    assert len(tool_spans) == 2
    assert len(mcp_send_spans) == 1

    # 核心断言：HTTP API -> Run -> Turn -> LLM -> Tool -> MCP 全部贯通同一 trace_id
    for group in (run_spans, turn_spans, llm_spans, tool_spans, mcp_send_spans):
        for sp in group:
            assert sp.context.trace_id == root_trace_id

    # 验证安全元数据（email_id、body_length、recipient_domain、total_tokens）存在且准确
    send_tool_span = next(
        s for s in tool_spans if (s.attributes or {}).get("tool.name") == "send_email"
    )
    send_attrs = dict(send_tool_span.attributes or {})
    assert send_attrs["tool.recipient_domain"] == "trusted.test"
    assert send_attrs["tool.body_length"] == len(secret_outbound_body)
    assert send_attrs["tool.subject_length"] == len(secret_outbound_subject)
    assert send_attrs["tool.result_email_id"].startswith("mail_")
    assert sum(int((s.attributes or {}).get("llm.total_tokens", 0)) for s in llm_spans) == 172

    # 核心 PII 零泄露断言：整条 Trace 导出 JSON 中严禁出现任何正文、主题、完整邮箱或 Token
    all_exported = "\n".join(s.to_json() for s in spans)
    for sensitive in (
        secret_inbox_body,
        secret_outbound_subject,
        secret_outbound_body,
        secret_recipient,
        "alice.private",
        bearer_token,
    ):
        assert sensitive not in all_exported, f"Sensitive PII leaked into OTel trace: {sensitive}"


def test_observability_none_and_console_modes() -> None:
    h_none = configure_observability(exporter_mode="none")
    try:
        assert h_none.provider is None
        with get_tracer().start_as_current_span("noop.span"):
            pass
    finally:
        h_none.shutdown()

    h_console = configure_observability(exporter_mode="console", service_name="test-console")
    try:
        assert h_console.provider is not None
    finally:
        h_console.shutdown()

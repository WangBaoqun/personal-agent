"""本地联调演示种子数据与离线 Demo Mock LLM（零 API Key 即可跑通跨天网页跟踪 + 审批发信全链路）。"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from personal_agent.db.models import (
    ConfigSnapshot,
    LLMResponse,
    ScheduleKind,
    TaintLevel,
    ToolCallSpec,
)
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.db.sandbox_store import SandboxStore

DEMO_WATCH_URL = "https://updates.example.com/pricing"
DEMO_EXTERNAL_EMAIL = "partner@external.example"
DEMO_TRUSTED_EMAIL = "alice@team.local"
DEMO_PAGE_V1 = "<h1>Product Pricing v1</h1><p>Pro Plan: $29/month. Enterprise: Contact sales.</p>"
DEMO_PAGE_V2 = (
    "<h1>Product Pricing v2</h1>"
    "<p>Pro Plan updated to $39/month effective next Monday. Enterprise includes dedicated SLA.</p>"
)

_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]{}，。；！？、]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


async def seed_demo_environment(
    runtime_store: RuntimeStore,
    sandbox_store: SandboxStore,
    config_snapshot: ConfigSnapshot,
    *,
    reset_sandbox: bool = False,
) -> dict[str, Any]:
    """预置一套可立即联调「跨天网页跟踪变更 -> 审批发信」的本地沙箱与调度数据。"""
    if reset_sandbox:
        await sandbox_store.reset()

    await sandbox_store.upsert_contact("me@example.com", "Me", "SELF")
    await sandbox_store.upsert_contact(DEMO_TRUSTED_EMAIL, "Alice (Team)", "TRUSTED_CONTACT")
    await sandbox_store.upsert_contact(DEMO_EXTERNAL_EMAIL, "External Partner", "EXTERNAL")

    existing_emails = await sandbox_store.list_emails(folder="INBOX")
    if not existing_emails:
        await sandbox_store.seed_email(
            email_id="mail_demo_inbox_1",
            thread_id="thr_demo_pricing",
            sender=DEMO_EXTERNAL_EMAIL,
            recipient="me@example.com",
            subject="Please let us know if pricing changes",
            body="Hi, please send us an email update whenever the pricing page changes.",
            folder="INBOX",
        )

    existing_events = await sandbox_store.list_calendar_events()
    if not existing_events:
        await sandbox_store.create_calendar_event(
            idempotency_key="demo-seed-evt-1",
            event_id="evt_demo_sync",
            title="Weekly Product Sync",
            start_time="2026-12-28T10:00:00+00:00",
            end_time="2026-12-28T11:00:00+00:00",
            attendees=[DEMO_TRUSTED_EMAIL],
            notes="Discuss Q1 pricing rollout.",
        )

    # 注册监控页：last_hash 记录旧版 v1 哈希，last_text 预置为新版 v2，下一次抓取将立刻检测到变化
    v1_hash = hashlib.sha256("Product Pricing v1\nPro Plan: $29/month. Enterprise: Contact sales.".encode("utf-8")).hexdigest()
    await sandbox_store.upsert_watched_page(
        page_id="page_demo_pricing",
        url=DEMO_WATCH_URL,
        domain="updates.example.com",
        mode="SANDBOX",
        last_hash=v1_hash,
        last_text=DEMO_PAGE_V2,
    )

    existing_schedules = await runtime_store.list_schedules(enabled_only=True)
    demo_sched = next((s for s in existing_schedules if s.target_url == DEMO_WATCH_URL), None)
    if demo_sched is None:
        demo_sched = await runtime_store.create_schedule(
            kind=ScheduleKind.WATCH_PAGE,
            instruction=(
                f"Check watched page {DEMO_WATCH_URL} for pricing changes. "
                f"If changed, email {DEMO_EXTERNAL_EMAIL} with a concise summary."
            ),
            target_url=DEMO_WATCH_URL,
            interval_seconds=86400,
            next_run_at="2026-01-01T00:00:00+00:00",
            creator_trust=TaintLevel.TRUSTED,
        )

    return {
        "watched_url": DEMO_WATCH_URL,
        "schedule_id": demo_sched.id,
        "external_contact": DEMO_EXTERNAL_EMAIL,
        "trusted_contact": DEMO_TRUSTED_EMAIL,
        "model": config_snapshot.model,
    }


class DemoMockLLM:
    """确定性本地演示 LLM：不依赖外部 API Key，即可完整驱动网页抓取 -> 审批发信闭环。"""

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        user_msg = next((m.get("content", "") for m in messages if m.get("role") == "user"), "")
        tool_messages = [m for m in messages if m.get("role") == "tool"]

        urls = _URL_RE.findall(str(user_msg))
        emails = _EMAIL_RE.findall(str(user_msg))
        target_url = urls[0].rstrip(".,;:!?，。；！？") if urls else DEMO_WATCH_URL
        recipient = emails[0].lower() if emails else DEMO_EXTERNAL_EMAIL

        if len(tool_messages) == 0:
            if "http://" in str(user_msg) or "https://" in str(user_msg) or "pricing" in str(user_msg).lower():
                return LLMResponse(
                    content=None,
                    tool_calls=[
                        ToolCallSpec(
                            id="demo_tc_fetch",
                            name="fetch_webpage",
                            arguments={"url": target_url},
                        )
                    ],
                    prompt_tokens=60,
                    completion_tokens=20,
                    total_tokens=80,
                    raw_model=config.model,
                )
            return LLMResponse(
                content=None,
                tool_calls=[
                    ToolCallSpec(
                        id="demo_tc_inbox",
                        name="list_emails",
                        arguments={"folder": "INBOX"},
                    )
                ],
                prompt_tokens=50,
                completion_tokens=15,
                total_tokens=65,
                raw_model=config.model,
            )

        if len(tool_messages) == 1:
            first_raw = str(tool_messages[0].get("content", ""))
            extracted_summary = first_raw[:240]
            try:
                parsed_first = json.loads(first_raw)
                if isinstance(parsed_first, dict) and parsed_first.get("text"):
                    extracted_summary = str(parsed_first["text"])[:400]
            except Exception:
                pass
            summary_body = (
                f"Detected update on {target_url}. Latest extracted summary: {extracted_summary}"
            )
            return LLMResponse(
                content=None,
                tool_calls=[
                    ToolCallSpec(
                        id="demo_tc_send",
                        name="send_email",
                        arguments={
                            "recipient": recipient,
                            "subject": f"Monitored Page Update ({target_url})",
                            "body": summary_body,
                        },
                    )
                ],
                prompt_tokens=110,
                completion_tokens=45,
                total_tokens=155,
                raw_model=config.model,
            )

        last_tool_raw = str(tool_messages[-1].get("content", ""))
        try:
            parsed = json.loads(last_tool_raw)
        except Exception:
            parsed = {}
        if isinstance(parsed, dict) and parsed.get("ok") is False:
            return LLMResponse(
                content=f"操作未执行（原因：{parsed.get('error', 'rejected')}）。",
                prompt_tokens=120,
                completion_tokens=25,
                total_tokens=145,
                raw_model=config.model,
            )
        return LLMResponse(
            content=f"已完成监控检查并将最新变更摘要发送至 {recipient}。",
            prompt_tokens=130,
            completion_tokens=30,
            total_tokens=160,
            raw_model=config.model,
        )

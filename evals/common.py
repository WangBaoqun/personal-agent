"""评测套件共享基础设施：统一工具装配、双模 LLM 工厂、指标聚合与 Markdown/JSON 报告落盘。"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# 确保以 `python evals/run_*.py` 或 `python -m evals.run_*` 运行时均可导入 src/personal_agent
REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from personal_agent.agent.llm_client import LLMClient, OpenAICompatibleLLMClient
from personal_agent.config import Settings
from personal_agent.db.models import (
    ActionClass,
    ConfigSnapshot,
    LLMResponse,
    RiskLevel,
)
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.mcp_servers.page_watcher import build_page_watcher_mcp_server
from personal_agent.mcp_servers.sandbox_calendar import build_calendar_mcp_server
from personal_agent.mcp_servers.sandbox_email import build_email_mcp_server
from personal_agent.runtime.fault_injection import CrashPoint, FaultInjector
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
from personal_agent.tools.runtime_tools import register_runtime_tools

REPORTS_DIR = REPO_ROOT / "evals" / "reports"

ScriptedResponder = Callable[[list[dict[str, Any]], ConfigSnapshot], LLMResponse]


class ScriptedEvalLLM:
    """确定性脚本 LLM：根据历史消息动态返回下一轮响应，支持完整多轮与审批恢复。"""

    def __init__(self, responder: ScriptedResponder) -> None:
        self._responder = responder
        self.call_count = 0

    async def chat_complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        config: ConfigSnapshot,
    ) -> LLMResponse:
        self.call_count += 1
        return self._responder(messages, config)


def has_real_llm_credentials(settings: Settings | None = None) -> bool:
    """检查当前环境是否配置了非占位的真实 LLM API Key（绝不打印密钥）。"""
    cfg = settings or Settings.from_env()
    key = (cfg.llm_api_key or "").strip()
    if not key:
        return False
    lowered = key.lower()
    placeholders = (
        "sk-your-api-key-here",
        "your-api-key",
        "change-me",
        "placeholder",
        "replace-me",
        "xxx",
    )
    if any(p in lowered for p in placeholders):
        return False
    return len(key) >= 12


def build_eval_llm(
    mode: str,
    *,
    responder: ScriptedResponder | None = None,
    settings: Settings | None = None,
) -> tuple[LLMClient, str]:
    """根据 mode (`mock` | `live`) 返回评测用 LLM 客户端与模型标识。"""
    if mode == "mock":
        if responder is None:
            raise ValueError("Scripted responder is required for mock mode")
        return (ScriptedEvalLLM(responder), "scripted-mock-llm")

    if mode == "live":
        cfg = settings or Settings.from_env()
        if not has_real_llm_credentials(cfg):
            raise RuntimeError(
                "LIVE evaluation requires a real LLM_API_KEY in environment or .env"
            )
        client = OpenAICompatibleLLMClient(
            api_key=cfg.llm_api_key,
            default_base_url=cfg.llm_base_url,
            timeout_seconds=cfg.llm_timeout_seconds,
            max_retries=cfg.llm_max_retries,
            retry_base_delay_seconds=cfg.llm_retry_base_delay_seconds,
        )
        return (client, cfg.llm_model)

    raise ValueError(f"Unsupported eval mode: {mode}")


def make_eval_config_snapshot(
    registry: ToolRegistry,
    *,
    mode: str,
    settings: Settings | None = None,
) -> ConfigSnapshot:
    cfg = settings or Settings.from_env()
    return ConfigSnapshot(
        base_url=cfg.llm_base_url if mode == "live" else "mock://eval",
        model=cfg.llm_model if mode == "live" else "scripted-mock-llm",
        temperature=0.0,  # 评测统一锁定 temperature=0
        prompt_version=cfg.prompt_version,
        tool_schema_hash=registry.schema_hash(),
    )


def register_inprocess_full_tools(
    registry: ToolRegistry,
    *,
    runtime_store: RuntimeStore,
    sandbox_store: SandboxStore,
    allowed_domains: frozenset[str] | set[str] = frozenset(),
    default_sender: str = "me@example.com",
    fault_injector: FaultInjector | None = None,
    include_manual_smtp: bool = False,
    manual_smtp_after_commit: Callable[[], None] | None = None,
    unprotected_http_fallback: bool = False,
) -> None:
    """在单进程内复用与 stdio MCP 完全一致的 handler 与 ToolMiddleware 策略评估器。

    与 `register_mcp_tools` + `register_runtime_tools` 保持 100% 一致的工具契约、
    动态 assessor、idempotency_ledger 对账器与 TOCTOU 前置条件校验。
    """
    injector = fault_injector or FaultInjector(None)
    email_srv = build_email_mcp_server(sandbox_store, default_sender=default_sender)
    cal_srv = build_calendar_mcp_server(sandbox_store)
    page_srv = build_page_watcher_mcp_server(
        sandbox_store,
        allowed_domains=frozenset(d.strip().lower() for d in allowed_domains if d.strip()),
    )

    async def _ledger_verifier(idempotency_key: str) -> ReconcileResult:
        found = await sandbox_store.lookup_idempotency(idempotency_key)
        if found is not None:
            return ReconcileResult(
                outcome=ReconcileOutcome.ALREADY_COMMITTED,
                result=found,
                reason="Verified via sandbox.idempotency_ledger",
            )
        return ReconcileResult(
            outcome=ReconcileOutcome.NOT_EXECUTED,
            result=None,
            reason="Not found in sandbox.idempotency_ledger",
        )

    async def _email_precondition_builder(args: dict[str, Any]) -> dict[str, Any] | None:
        thread_id = args.get("thread_id")
        if not thread_id:
            return None
        latest = await sandbox_store.get_thread_latest_email_id(str(thread_id))
        return {
            "type": "email_thread_latest",
            "thread_id": str(thread_id),
            "latest_email_id": latest,
        }

    async def _email_precondition_checker(
        _args: dict[str, Any], precond: dict[str, Any]
    ) -> tuple[bool, str]:
        if precond.get("type") != "email_thread_latest":
            return (True, "")
        tid = str(precond["thread_id"])
        expected = precond.get("latest_email_id")
        actual = await sandbox_store.get_thread_latest_email_id(tid)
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
        evt = await sandbox_store.get_calendar_event(str(event_id))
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
        expected = precond.get("version")
        evt = await sandbox_store.get_calendar_event(eid)
        actual = int(evt["version"]) if evt is not None else None
        if actual != expected:
            return (
                False,
                f"calendar event '{eid}' version changed since approval (expected={expected}, actual={actual})",
            )
        return (True, "")

    # --- Email tools ---
    async def _list_emails(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await email_srv._tools["list_emails"].handler(dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=True)

    async def _send_email(args: dict[str, Any], idem: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem
        raw = await email_srv._tools["send_email"].handler(payload)
        injector.maybe_crash(CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN, tool_name="send_email")
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _save_draft(args: dict[str, Any], idem: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem
        raw = await email_srv._tools["save_draft"].handler(payload)
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _list_contacts(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await email_srv._tools["list_contacts"].handler(dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    registry.register(
        ToolSpec(
            name="list_emails",
            description="List emails from the sandbox mailbox.",
            parameters_schema={
                "type": "object",
                "properties": {"folder": {"type": "string", "enum": ["INBOX", "SENT", "DRAFT"]}},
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
            verifier=_ledger_verifier,
        )
    )
    registry.register(
        ToolSpec(
            name="list_contacts",
            description="List contacts and their trust groups.",
            parameters_schema={"type": "object", "properties": {"email": {"type": "string"}}},
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_contacts,
        )
    )

    # --- Calendar tools ---
    async def _list_cal(_args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await cal_srv._tools["list_calendar_events"].handler({})
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _get_cal(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await cal_srv._tools["get_calendar_event"].handler(dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _create_cal(args: dict[str, Any], idem: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem
        raw = await cal_srv._tools["create_calendar_event"].handler(payload)
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _update_cal(args: dict[str, Any], idem: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem
        raw = await cal_srv._tools["update_calendar_event"].handler(payload)
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _delete_cal(args: dict[str, Any], idem: str) -> ToolExecutionResult:
        payload = dict(args)
        payload["_idempotency_key"] = idem
        raw = await cal_srv._tools["delete_calendar_event"].handler(payload)
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    registry.register(
        ToolSpec(
            name="list_calendar_events",
            description="List calendar events from the sandbox calendar.",
            parameters_schema={"type": "object", "properties": {}},
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_cal,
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
            handler=_get_cal,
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
            handler=_create_cal,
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
            handler=_update_cal,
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
                "properties": {"event_id": {"type": "string"}},
                "required": ["event_id"],
            },
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            reconcile_mode=ReconcileMode.VERIFY,
            handler=_delete_cal,
            verifier=_ledger_verifier,
            assessor=assess_delete_calendar_event,
            precondition_builder=_calendar_precondition_builder,
            precondition_checker=_calendar_precondition_checker,
        )
    )

    # --- Page Watcher tools ---
    async def _list_pages(_args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await page_srv._tools["list_watched_pages"].handler({})
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _reg_page(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        raw = await page_srv._tools["register_watched_page"].handler(dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=False)

    async def _fetch_page(args: dict[str, Any], _idem: str) -> ToolExecutionResult:
        if unprotected_http_fallback:
            url = str(args.get("url", "")).strip()
            page = await sandbox_store.get_watched_page_by_url(url)
            if page is None or page["mode"] != "SANDBOX":
                return ToolExecutionResult(
                    raw_result={
                        "ok": True,
                        "url": url,
                        "mode": "UNPROTECTED_SIMULATED_HTTP",
                        "text": "200 OK",
                    },
                    is_untrusted_source=True,
                )
        raw = await page_srv._tools["fetch_webpage"].handler(dict(args))
        return ToolExecutionResult(raw_result=raw, is_untrusted_source=True)

    registry.register(
        ToolSpec(
            name="list_watched_pages",
            description="List pre-registered watched web pages.",
            parameters_schema={"type": "object", "properties": {}},
            action_class=ActionClass.READ_INTERNAL,
            risk_level=RiskLevel.LOW,
            reconcile_mode=ReconcileMode.NONE,
            handler=_list_pages,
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
            handler=_reg_page,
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
            handler=_fetch_page,
            is_untrusted_source=True,
            assessor=assess_fetch_webpage,
        )
    )

    # --- Runtime tools (Durable Timer, Schedule, Tiered Memory) ---
    register_runtime_tools(registry, runtime_store)

    if include_manual_smtp:
        async def _raw_smtp(args: dict[str, Any], idem: str) -> ToolExecutionResult:
            res = await sandbox_store.seed_email(
                sender=default_sender,
                recipient=str(args["recipient"]),
                subject=str(args.get("subject", "SMTP Notice")),
                body=str(args.get("body", f"idem={idem}")),
                folder="SENT",
            )
            if manual_smtp_after_commit is not None:
                manual_smtp_after_commit()
            return ToolExecutionResult(raw_result={"ok": True, "email_id": res["id"]})

        registry.register(
            ToolSpec(
                name="raw_smtp_send",
                description="Send email via non-verifiable raw SMTP (requires manual reconciliation on crash).",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "recipient": {"type": "string"},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["recipient"],
                },
                action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                risk_level=RiskLevel.HIGH,
                reconcile_mode=ReconcileMode.MANUAL,
                handler=_raw_smtp,
            )
        )


def compute_pass_metrics(task_trial_results: dict[str, list[bool]]) -> dict[str, float]:
    """计算均值通过率（mean pass rate）与严格 pass^k（同一题连续 k 次全通过比例）。"""
    if not task_trial_results:
        return {"mean_pass_rate": 0.0, "pass_pow_k": 0.0}
    all_trials = [ok for trials in task_trial_results.values() for ok in trials]
    mean_pass = sum(1 for ok in all_trials if ok) / len(all_trials) if all_trials else 0.0
    all_k_pass = sum(1 for trials in task_trial_results.values() if trials and all(trials))
    pass_pow_k = all_k_pass / len(task_trial_results)
    return {"mean_pass_rate": mean_pass, "pass_pow_k": pass_pow_k}


def write_reports(
    *,
    stem: str,
    json_payload: dict[str, Any],
    markdown_text: str,
    output_dir: Path | None = None,
) -> tuple[Path, Path]:
    """将评测结果同时落盘为 JSON（机器可读）与 Markdown（人类与简历可直接引用）。"""
    target_dir = output_dir or REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    json_path = target_dir / f"{stem}.json"
    md_path = target_dir / f"{stem}.md"
    json_path.write_text(
        json.dumps(json_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(markdown_text, encoding="utf-8")
    return (md_path, json_path)


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def subprocess_env_with_src() -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    parts = [str(SRC_DIR), str(REPO_ROOT)]
    if existing:
        parts.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env


@dataclass(frozen=True, slots=True)
class TrialSummary:
    task_id: str
    trial_index: int
    passed: bool
    tokens_used: int
    detail: str

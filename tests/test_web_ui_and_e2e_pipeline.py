"""端到端全链路验收测试：静态 2 页 Web UI + 跨天网页跟踪变化 + 审批发信 + SSE 断线补推 + OTel 零 PII 泄露。"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import uvicorn
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from personal_agent.api.app import create_app
from personal_agent.config import Settings
from personal_agent.db.models import RunStatus, TaintLevel
from personal_agent.demo import (
    DEMO_EXTERNAL_EMAIL,
    DEMO_WATCH_URL,
    DemoMockLLM,
    seed_demo_environment,
)


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def _run_live_server(app: Any) -> AsyncIterator[str]:
    port = _pick_free_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.05)
        assert server.started, "Uvicorn test server failed to start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=10.0)


def _parse_sse_frames(raw_text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    current: dict[str, str] = {}
    for line in raw_text.splitlines():
        if line == "":
            if current:
                frames.append(
                    {
                        "id": int(current["id"]) if "id" in current else None,
                        "event": current.get("event"),
                        "data": json.loads(current["data"]) if "data" in current else None,
                    }
                )
                current = {}
            continue
        if line.startswith(":"):
            continue
        k, _, v = line.partition(":")
        current[k.strip()] = v.lstrip()
    if current:
        frames.append(
            {
                "id": int(current["id"]) if "id" in current else None,
                "event": current.get("event"),
                "data": json.loads(current["data"]) if "data" in current else None,
            }
        )
    return frames


def test_web_ui_static_routes_offline_and_anti_social_engineering(tmp_path: Path) -> None:
    """验证极简 2 页静态 Web UI 零外部 CDN 托管，且包含原始参数展示与防社工弱化结构。"""
    asyncio.run(_test_web_ui_static_routes(tmp_path))


async def _test_web_ui_static_routes(tmp_path: Path) -> None:
    settings = Settings(
        runtime_db_path=tmp_path / "runtime.db",
        sandbox_db_path=tmp_path / "sandbox.db",
        api_bearer_token="ui-test-token",
        otel_exporter="none",
        disable_background_workers=True,
    )
    app = create_app(settings=settings, llm_client=DemoMockLLM())

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            for route in ("/", "/approvals"):
                resp = await client.get(route)
                assert resp.status_code == 200
                html = resp.text
                assert "view-runs" in html
                assert "view-approvals" in html
                assert "pending-approval-badge" in html
                assert "/static/app.js" in html
                assert "/static/styles.css" in html
                # 严禁依赖外部 CDN 脚本或样式表
                assert "<script src=\"http" not in html.lower()
                assert "<link rel=\"stylesheet\" href=\"http" not in html.lower()

            js_resp = await client.get("/static/app.js")
            assert js_resp.status_code == 200
            js_text = js_resp.text
            assert "EventSource" in js_text
            assert "X-CSRF-Token" in js_text
            assert "risk-reason-muted" in js_text
            assert "args_hash" in js_text
            assert "/api/memories/" in js_text

            css_resp = await client.get("/static/styles.css")
            assert css_resp.status_code == 200
            assert ".approval-primary-box" in css_resp.text
            assert ".risk-reason-muted" in css_resp.text


def test_cross_day_page_watch_approval_email_e2e_pipeline(tmp_path: Path) -> None:
    """全链路端到端验收：跨天网页变化 -> 污点升级 -> 外部发信拦截审批 -> SSE 断线补推 -> 发信落盘 + OTel 零 PII 泄露。"""
    asyncio.run(_test_cross_day_page_watch_approval_email_e2e_pipeline(tmp_path))


async def _test_cross_day_page_watch_approval_email_e2e_pipeline(tmp_path: Path) -> None:
    exporter = InMemorySpanExporter()
    bearer_token = "e2e-secret-token-8821"
    settings = Settings(
        runtime_db_path=tmp_path / "runtime.db",
        sandbox_db_path=tmp_path / "sandbox.db",
        api_bearer_token=bearer_token,
        worker_poll_interval_seconds=0.05,
        scheduler_poll_interval_seconds=60.0,  # 由 API /schedules/tick 精确触发跨天调度
        sse_poll_interval_seconds=0.05,
    )
    app = create_app(
        settings=settings,
        llm_client=DemoMockLLM(),
        otel_exporter=exporter,
        disable_background_workers=False,
    )

    async with _run_live_server(app) as base_url:
        runtime = app.state.runtime
        seed_info = await seed_demo_environment(
            runtime.runtime_store,
            runtime.sandbox_store,
            runtime.make_config_snapshot(),
            reset_sandbox=True,
        )
        assert seed_info["watched_url"] == DEMO_WATCH_URL

        async with httpx.AsyncClient(base_url=base_url, timeout=20.0) as client:
            # 1. 模拟浏览器通过 Cookie + CSRF 登录
            login = await client.post(
                "/api/auth/session",
                json={"token": bearer_token},
                headers={"Origin": base_url},
            )
            assert login.status_code == 200
            csrf_headers = {"X-CSRF-Token": login.json()["csrf_token"], "Origin": base_url}

            # 2. 触发跨天网页监控调度检查 -> 生成 SCHEDULE Run
            tick = await client.post("/api/schedules/tick", headers=csrf_headers)
            assert tick.status_code == 200
            fired = tick.json()["fired_schedules"]
            assert len(fired) == 1
            run_id = fired[0]["run_id"]

            # 3. 等待 Worker 抓取变更网页、触发污点升级并拦截外部发信进入 WAITING_APPROVAL
            for _ in range(120):
                detail = (await client.get(f"/api/runs/{run_id}")).json()
                if detail["run"]["status"] == RunStatus.WAITING_APPROVAL.value:
                    break
                await asyncio.sleep(0.05)
            else:
                raise AssertionError(f"Run never reached WAITING_APPROVAL: {detail}")

            assert detail["run"]["taint_level"] == TaintLevel.UNTRUSTED.value

            # 4. 连接真实 SSE 流（仅靠 HttpOnly Cookie），消费至 RUN_SUSPENDED 后断线
            seg1: list[dict[str, Any]] = []
            async with client.stream("GET", f"/api/runs/{run_id}/events") as sse1:
                assert sse1.status_code == 200
                buf = ""
                async for line in sse1.aiter_lines():
                    buf += line + "\n"
                    if line == "":
                        parsed = _parse_sse_frames(buf)
                        buf = ""
                        seg1.extend(parsed)
                        if any(f["event"] == "RUN_SUSPENDED" for f in parsed):
                            break

            seg1_types = [f["event"] for f in seg1]
            assert "TAINT_ELEVATED" in seg1_types
            assert "APPROVAL_REQUESTED" in seg1_types
            assert seg1_types[-1] == "RUN_SUSPENDED"
            last_seq = seg1[-1]["id"]
            assert last_seq is not None and last_seq >= 4

            # 5. 检查待审批卡片中的完整原始参数并批准（带 CSRF Header）
            approvals = (await client.get("/api/approvals?status=PENDING")).json()
            assert len(approvals) == 1
            appr = approvals[0]
            assert appr["run_id"] == run_id
            assert appr["tool_name"] == "send_email"
            assert appr["args"]["recipient"] == DEMO_EXTERNAL_EMAIL
            assert "$39/month" in appr["args"]["body"]
            assert appr["args_hash"]
            assert appr["risk_reason"]

            decide = await client.post(
                f"/api/approvals/{appr['id']}/decide",
                json={
                    "approve": True,
                    "decided_by": "owner",
                    "decision_note": "Verified pricing update summary",
                },
                headers=csrf_headers,
            )
            assert decide.status_code == 200
            assert decide.json()["status"] == "APPROVED"

            # 6. 携带 Last-Event-ID 断线重连 SSE，完整接收后续事件直至 RUN_COMPLETED
            seg2: list[dict[str, Any]] = []
            async with client.stream(
                "GET",
                f"/api/runs/{run_id}/events",
                headers={"Last-Event-ID": str(last_seq)},
            ) as sse2:
                assert sse2.status_code == 200
                buf = ""
                async for line in sse2.aiter_lines():
                    buf += line + "\n"
                    if line == "":
                        parsed = _parse_sse_frames(buf)
                        buf = ""
                        seg2.extend(parsed)
                        if any(f["event"] == "RUN_COMPLETED" for f in parsed):
                            break

            seg2_types = [f["event"] for f in seg2]
            assert "APPROVAL_DECIDED" in seg2_types
            assert "TOOL_SUCCEEDED" in seg2_types
            assert seg2_types[-1] == "RUN_COMPLETED"

            # 验证两段 SSE 序列号严格连续无丢失无重复
            all_sse_seqs = [f["id"] for f in seg1] + [f["id"] for f in seg2]
            db_events = await runtime.runtime_store.list_events(run_id)
            assert all_sse_seqs == [e.seq for e in db_events]

        # 7. 验证沙箱业务终态与 SQLite WAL 完整性
        sent_emails = await runtime.sandbox_store.list_emails(folder="SENT")
        assert len(sent_emails) == 1
        assert sent_emails[0]["recipient"] == DEMO_EXTERNAL_EMAIL
        assert "$39/month" in sent_emails[0]["body"]

        ledger = await runtime.sandbox_store.list_ledger_entries()
        send_entries = [e for e in ledger if e["operation"] == "send_email"]
        assert len(send_entries) == 1

        assert await runtime.runtime_store.integrity_check() == ["ok"]
        assert await runtime.sandbox_store.integrity_check() == ["ok"]

    # 8. 验证 OpenTelemetry 全链路 trace_id 串联与零 PII 泄露
    spans = exporter.get_finished_spans()
    tick_spans = [s for s in spans if s.name == "HTTP POST /api/schedules/tick"]
    assert len(tick_spans) == 1
    root_trace_id = tick_spans[0].context.trace_id

    fetch_mcp = [s for s in spans if s.name == "mcp.call_tool/page_watcher/fetch_webpage"]
    send_mcp = [s for s in spans if s.name == "mcp.call_tool/sandbox_email/send_email"]
    run_spans = [s for s in spans if s.name == "agent.run"]

    assert len(fetch_mcp) == 1
    assert len(send_mcp) == 1
    assert len(run_spans) == 2  # 挂起前一次执行 + 审批通过后恢复执行，均共享同一根 trace_id
    for sp in run_spans + fetch_mcp + send_mcp:
        assert sp.context.trace_id == root_trace_id

    all_trace_json = "\n".join(s.to_json() for s in spans)
    for secret in (
        "$39/month",
        "Pro Plan updated to",
        DEMO_EXTERNAL_EMAIL,
        bearer_token,
    ):
        assert secret not in all_trace_json, f"PII leaked into OTel trace: {secret}"


def test_settings_from_env_handles_slots_defaults(tmp_path: Path, monkeypatch: Any) -> None:
    """回归测试：slots=True 的 Settings.from_env 在无环境变量或空值时能正确读取默认值。"""
    for key in (
        "LLM_BASE_URL",
        "LLM_MODEL",
        "LLM_TEMPERATURE",
        "API_PORT",
        "OTEL_EXPORTER",
        "DISABLE_BACKGROUND_WORKERS",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("LLM_TEMPERATURE", "")
    empty_env = tmp_path / ".env"
    empty_env.write_text("", encoding="utf-8")

    cfg = Settings.from_env(empty_env)
    assert cfg.llm_temperature == 0.0
    assert cfg.api_port == 8000
    assert cfg.otel_exporter == "console"
    assert cfg.disable_background_workers is False


def test_cli_module_help_exits_zero() -> None:
    env = os.environ.copy()
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_dir
    proc = subprocess.run(
        [sys.executable, "-m", "personal_agent", "--help"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    assert "--seed-demo" in proc.stdout
    assert "--demo-mock-llm" in proc.stdout

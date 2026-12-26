"""测试 FastAPI 网关生命周期、双模鉴权/CSRF、REST 接口与混合模式 SSE 断线补推。"""

from __future__ import annotations

import asyncio
import json
import socket
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest
import uvicorn

from personal_agent.api.app import create_app
from personal_agent.config import Settings
from personal_agent.db.models import (
    ActionClass,
    ConfigSnapshot,
    LLMResponse,
    MemoryScope,
    MemoryTier,
    RiskLevel,
    RunStatus,
    ScheduleKind,
    TaintLevel,
    ToolCallSpec,
)
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.db.sqlite import SingleWriterSQLite


class ScriptedLLM:
    """确定性脚本化 LLM：按调用顺序返回预设响应。"""

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls: int = 0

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
        return LLMResponse(content="Done.", total_tokens=20, raw_model=config.model)


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def _run_live_server(app: Any) -> AsyncIterator[str]:
    """在同一事件循环内启动真实 uvicorn 本地服务（随机空闲端口），验证真实 HTTP/1.1 SSE 流。"""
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


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "runtime_db_path": tmp_path / "runtime.db",
        "sandbox_db_path": tmp_path / "sandbox.db",
        "api_bearer_token": "secret-local-token-xyz",
        "worker_poll_interval_seconds": 0.05,
        "scheduler_poll_interval_seconds": 0.2,
        "sse_poll_interval_seconds": 0.05,
        "sse_heartbeat_interval_seconds": 5.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)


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


def test_auth_bearer_cookie_csrf_and_origin_enforcement(tmp_path: Path) -> None:
    asyncio.run(_test_auth_bearer_cookie_csrf_and_origin_enforcement(tmp_path))


async def _test_auth_bearer_cookie_csrf_and_origin_enforcement(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, disable_background_workers=True)
    app = create_app(settings=settings, llm_client=ScriptedLLM([]))

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. /api/health 公开可访问，且关闭后台 Worker 时生效
            h = await client.get("/api/health")
            assert h.status_code == 200
            h_body = h.json()
            assert h_body["status"] == "ok"
            assert h_body["background_workers_enabled"] is False
            assert len(h_body["mcp_active_pids"]) == 3

            # 2. 未鉴权访问受保护接口返回 401
            assert (await client.get("/api/runs")).status_code == 401
            assert (await client.post("/api/runs", json={"user_input": "hi"})).status_code == 401

            # 3. 错误 Bearer 返回 401
            bad_hdr = {"Authorization": "Bearer wrong-token"}
            assert (await client.get("/api/runs", headers=bad_hdr)).status_code == 401

            # 4. 正确 Bearer 支持读与写，但跨源 Origin 仍被 403 拦截
            good_hdr = {"Authorization": "Bearer secret-local-token-xyz"}
            cross_origin = await client.post(
                "/api/runs",
                json={"user_input": "hello"},
                headers={**good_hdr, "Origin": "https://evil.example"},
            )
            assert cross_origin.status_code == 403

            created = await client.post(
                "/api/runs",
                json={"user_input": "hello via bearer"},
                headers=good_hdr,
            )
            assert created.status_code == 201
            run_id = created.json()["id"]

            # 5. 浏览器 Cookie 登录：下发 HttpOnly + SameSite=Strict Cookie 与 CSRF Cookie
            bad_login = await client.post("/api/auth/session", json={"token": "wrong"})
            assert bad_login.status_code == 401

            login = await client.post(
                "/api/auth/session",
                json={"token": "secret-local-token-xyz"},
                headers={"Origin": "http://testserver"},
            )
            assert login.status_code == 200
            csrf_token = login.json()["csrf_token"]
            assert csrf_token
            set_cookie_headers = login.headers.get_list("set-cookie")
            joined_cookies = "\n".join(set_cookie_headers).lower()
            assert "pa_session=" in joined_cookies
            assert "httponly" in joined_cookies
            assert "samesite=strict" in joined_cookies
            assert "pa_csrf=" in joined_cookies

            # 6. Cookie 只读接口无需 Authorization Header
            sess = await client.get("/api/auth/session")
            assert sess.json()["authenticated"] is True
            assert sess.json()["mode"] == "cookie"
            runs_resp = await client.get("/api/runs")
            assert runs_resp.status_code == 200
            assert any(r["id"] == run_id for r in runs_resp.json())

            # 7. Cookie 写接口缺少或错误 X-CSRF-Token -> 403；跨源 Origin -> 403
            no_csrf = await client.post("/api/runs", json={"user_input": "no csrf"})
            assert no_csrf.status_code == 403

            bad_csrf = await client.post(
                "/api/runs",
                json={"user_input": "bad csrf"},
                headers={"X-CSRF-Token": "wrong-csrf"},
            )
            assert bad_csrf.status_code == 403

            evil_csrf = await client.post(
                "/api/runs",
                json={"user_input": "evil origin"},
                headers={
                    "X-CSRF-Token": csrf_token,
                    "Origin": "https://attacker.invalid",
                },
            )
            assert evil_csrf.status_code == 403

            ok_cookie_write = await client.post(
                "/api/runs",
                json={"user_input": "hello via cookie+csrf"},
                headers={
                    "X-CSRF-Token": csrf_token,
                    "Origin": "http://testserver",
                },
            )
            assert ok_cookie_write.status_code == 201

            # 8. 登出撤销会话后，旧 Cookie 立刻失效
            logout = await client.delete(
                "/api/auth/session",
                headers={"X-CSRF-Token": csrf_token, "Origin": "http://testserver"},
            )
            assert logout.status_code == 200
            assert (await client.get("/api/runs")).status_code == 401


def test_approval_cas_wakeup_and_sse_last_event_id_resume(tmp_path: Path) -> None:
    """验证完整 HITL 审批挂起 -> SSE 断线重连 Last-Event-ID 补推 -> CAS 并发防重 -> 恢复完成。"""
    asyncio.run(_test_approval_cas_wakeup_and_sse_last_event_id_resume(tmp_path))


async def _test_approval_cas_wakeup_and_sse_last_event_id_resume(tmp_path: Path) -> None:
    llm = ScriptedLLM(
        [
            LLMResponse(
                content=None,
                tool_calls=[
                    ToolCallSpec(
                        id="tc_ext_mail",
                        name="send_email",
                        arguments={
                            "recipient": "stranger@external.test",
                            "subject": "Status Update",
                            "body": "Here is the requested status report.",
                        },
                    )
                ],
                prompt_tokens=30,
                completion_tokens=20,
                total_tokens=50,
                raw_model="mock-model",
            ),
            LLMResponse(
                content="Email has been sent after your approval.",
                prompt_tokens=40,
                completion_tokens=15,
                total_tokens=55,
                raw_model="mock-model",
            ),
        ]
    )
    settings = _make_settings(tmp_path, disable_background_workers=False)
    app = create_app(settings=settings, llm_client=llm)

    async with _run_live_server(app) as base_url:
        runtime = app.state.runtime
        await runtime.sandbox_store.upsert_contact(
            "stranger@external.test", "External Partner", "EXTERNAL"
        )

        async with httpx.AsyncClient(base_url=base_url, timeout=15.0) as client:
            # 使用 Cookie 模式，验证原生 EventSource 同款 Cookie 鉴权（不传 Authorization 与 query token）
            login = await client.post(
                "/api/auth/session",
                json={"token": "secret-local-token-xyz"},
                headers={"Origin": base_url},
            )
            assert login.status_code == 200
            csrf_headers = {"X-CSRF-Token": login.json()["csrf_token"], "Origin": base_url}

            create_resp = await client.post(
                "/api/runs",
                json={"user_input": "Send the update to stranger@external.test"},
                headers=csrf_headers,
            )
            assert create_resp.status_code == 201
            run_id = create_resp.json()["id"]

            # 等待后台 Worker 自动挂起到 WAITING_APPROVAL
            for _ in range(80):
                detail = (await client.get(f"/api/runs/{run_id}")).json()
                if detail["run"]["status"] == RunStatus.WAITING_APPROVAL.value:
                    break
                await asyncio.sleep(0.05)
            else:
                pytest.fail(f"Run never reached WAITING_APPROVAL: {detail}")

            # 首次连接真实 HTTP/1.1 SSE（仅靠 HttpOnly Cookie），收到 RUN_SUSPENDED 后模拟客户端断线
            phase1_events: list[dict[str, Any]] = []
            async with client.stream("GET", f"/api/runs/{run_id}/events") as sse_resp:
                assert sse_resp.status_code == 200
                assert "text/event-stream" in sse_resp.headers["content-type"]
                buf = ""
                async for line in sse_resp.aiter_lines():
                    buf += line + "\n"
                    if line == "":
                        parsed = _parse_sse_frames(buf)
                        buf = ""
                        phase1_events.extend(parsed)
                        if any(f["event"] == "RUN_SUSPENDED" for f in parsed):
                            break

            assert phase1_events
            phase1_seqs = [f["id"] for f in phase1_events]
            assert phase1_seqs == list(range(1, len(phase1_seqs) + 1))
            assert any(f["event"] == "APPROVAL_REQUESTED" for f in phase1_events)
            disconnect_seq = phase1_seqs[-1]

            # 在 SSE 断开期间查询审批卡片并批准，同时验证第二次重复批准被 CAS 返回 409
            pending = (await client.get("/api/approvals?status=PENDING")).json()
            assert len(pending) == 1
            appr = pending[0]
            assert appr["tool_name"] == "send_email"
            assert appr["args"]["recipient"] == "stranger@external.test"
            assert appr["args_hash"]

            ok_decide = await client.post(
                f"/api/approvals/{appr['id']}/decide",
                json={"approve": True, "decided_by": "alice", "decision_note": "Looks good"},
                headers=csrf_headers,
            )
            assert ok_decide.status_code == 200
            assert ok_decide.json()["status"] == "APPROVED"

            dup_decide = await client.post(
                f"/api/approvals/{appr['id']}/decide",
                json={"approve": True, "decided_by": "alice"},
                headers=csrf_headers,
            )
            assert dup_decide.status_code == 409

            # 带 Last-Event-ID 重连 SSE，验证补推剩余事件直至 RUN_COMPLETED 且无丢无重
            phase2_events: list[dict[str, Any]] = []
            async with client.stream(
                "GET",
                f"/api/runs/{run_id}/events",
                headers={"Last-Event-ID": str(disconnect_seq)},
            ) as sse_resp2:
                assert sse_resp2.status_code == 200
                buf = ""
                async for line in sse_resp2.aiter_lines():
                    buf += line + "\n"
                    if line == "":
                        parsed = _parse_sse_frames(buf)
                        buf = ""
                        phase2_events.extend(parsed)
                        if any(f["event"] == "RUN_COMPLETED" for f in parsed):
                            break

            phase2_seqs = [f["id"] for f in phase2_events]
            assert phase2_seqs[0] == disconnect_seq + 1
            assert phase2_seqs == list(range(disconnect_seq + 1, phase2_seqs[-1] + 1))
            phase2_types = [f["event"] for f in phase2_events]
            assert "APPROVAL_DECIDED" in phase2_types
            assert "TOOL_SUCCEEDED" in phase2_types
            assert phase2_types[-1] == "RUN_COMPLETED"

            # 合并两段 SSE 事件应与 DB 事件日志严格一致（零丢失、零重复）
            db_events = await runtime.runtime_store.list_events(run_id)
            assert phase1_seqs + phase2_seqs == [e.seq for e in db_events]

            # 沙箱中恰好发送 1 封邮件
            sent = await runtime.sandbox_store.list_emails(folder="SENT")
            assert len(sent) == 1
            assert sent[0]["recipient"] == "stranger@external.test"


def test_schedules_memories_cancel_reconcile_and_cross_process_sse(tmp_path: Path) -> None:
    """验证 schedules、memories 晋升、cancel、human reconcile 与跨进程写库 SSE 兜底轮询。"""
    asyncio.run(_test_schedules_memories_cancel_reconcile_and_cross_process_sse(tmp_path))


async def _test_schedules_memories_cancel_reconcile_and_cross_process_sse(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, disable_background_workers=True)
    app = create_app(settings=settings, llm_client=ScriptedLLM([]))
    auth = {"Authorization": "Bearer secret-local-token-xyz"}

    async with app.router.lifespan_context(app):
        runtime = app.state.runtime
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. 创建 schedule、手动 tick 生成继承 TRUSTED 污点的 Run，再禁用 schedule
            sched_resp = await client.post(
                "/api/schedules",
                json={
                    "kind": ScheduleKind.WATCH_PAGE.value,
                    "instruction": "Check monitored page",
                    "target_url": "https://watch.example/news",
                    "interval_seconds": 3600,
                    "next_run_at": "2020-01-01T00:00:00+00:00",
                },
                headers=auth,
            )
            assert sched_resp.status_code == 201
            sched_id = sched_resp.json()["id"]

            tick_resp = await client.post("/api/schedules/tick", headers=auth)
            assert tick_resp.status_code == 200
            fired = tick_resp.json()["fired_schedules"]
            assert len(fired) == 1
            spawned_run_id = fired[0]["run_id"]

            dis_resp = await client.post(f"/api/schedules/{sched_id}/disable", headers=auth)
            assert dis_resp.status_code == 200
            assert dis_resp.json()["enabled"] is False

            # 2. 分层记忆：外部写入落入 UNTRUSTED_EXTERNAL_NOTE，通过 API 显式晋升为 TRUSTED_USER_FACT
            mem = await runtime.runtime_store.save_memory(
                content="Partner prefers Tuesday meetings",
                scope=MemoryScope.ENTITY,
                source_run_id=spawned_run_id,
                source_trust=TaintLevel.UNTRUSTED,
            )
            assert mem.tier == MemoryTier.UNTRUSTED_EXTERNAL_NOTE

            mems = (await client.get("/api/memories?tier=UNTRUSTED_EXTERNAL_NOTE", headers=auth)).json()
            assert any(m["id"] == mem.id for m in mems)

            prom = await client.post(f"/api/memories/{mem.id}/promote", headers=auth)
            assert prom.status_code == 200
            assert prom.json()["tier"] == MemoryTier.TRUSTED_USER_FACT.value
            assert prom.json()["verified_by_user"] is True

            # 3. 取消 Run（cancel_requested=True）
            cancel = await client.post(f"/api/runs/{spawned_run_id}/cancel", headers=auth)
            assert cancel.status_code == 200
            assert cancel.json()["cancel_requested"] is True

            # 4. 人工对账确认（NEEDS_HUMAN_RECONCILE -> PENDING）
            rec_run = await runtime.runtime_store.create_run(
                "Send via manual SMTP",
                runtime.make_config_snapshot(),
            )
            inv = await runtime.runtime_store.start_tool_invocation(
                run_id=rec_run.id,
                turn_index=0,
                tool_call_id="tc_manual_1",
                tool_name="smtp_send",
                args={"recipient": "boss@example.com"},
                action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                risk_level=RiskLevel.HIGH,
            )
            await runtime.runtime_store.record_tool_reconcile_unknown(inv, "Manual SMTP crashed")

            reconcile = await client.post(
                f"/api/runs/{rec_run.id}/reconcile",
                json={
                    "idempotency_key": inv.idempotency_key,
                    "already_executed": True,
                    "result_payload": {"sent": True},
                },
                headers=auth,
            )
            assert reconcile.status_code == 200
            assert reconcile.json()["status"] == RunStatus.PENDING.value

            # 5. 跨进程兜底 SSE：通过独立数据库连接直接写入事件（绕过内存广播器），验证 SSE 仍能实时推送
            ext_db = SingleWriterSQLite(settings.runtime_db_path)
            ext_store = RuntimeStore(ext_db)
            try:
                async def _external_writer() -> None:
                    await asyncio.sleep(0.12)
                    await ext_store.mark_run_succeeded(rec_run.id, "Completed by external worker")

                writer_task = asyncio.create_task(_external_writer())
                async with client.stream(
                    "GET",
                    f"/api/runs/{rec_run.id}/events",
                    headers={**auth, "Last-Event-ID": "1"},
                ) as sse_resp:
                    assert sse_resp.status_code == 200
                    raw_bytes = await sse_resp.aread()
                await writer_task
                frames = _parse_sse_frames(raw_bytes.decode("utf-8"))
                assert any(f["event"] == "RUN_COMPLETED" for f in frames)
            finally:
                ext_db.close()

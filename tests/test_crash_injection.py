"""Week 1 验收标准：在全部 4 个崩溃窗口与 CRUD 操作上进行真实子进程 os._exit(137) 崩溃恢复测试。"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from personal_agent.db import (
    ConfigSnapshot,
    EventType,
    InvocationStatus,
    RunStatus,
    RuntimeStore,
    SandboxStore,
    SingleWriterSQLite,
)
from personal_agent.runtime import CrashPoint

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_CLI = Path(__file__).resolve().parent / "crash_worker_cli.py"


def _spawn_worker(
    *,
    runtime_db: Path,
    sandbox_db: Path,
    scenario: str,
    worker_id: str,
    crash_point: CrashPoint | None = None,
    crash_tool: str | None = None,
    lease_ttl: float = 0.25,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env.pop("PA_CRASH_POINT", None)
    env.pop("PA_CRASH_TOOL", None)
    if crash_point is not None:
        env["PA_CRASH_POINT"] = crash_point.value
    if crash_tool is not None:
        env["PA_CRASH_TOOL"] = crash_tool

    return subprocess.run(
        [
            sys.executable,
            str(WORKER_CLI),
            "--runtime-db",
            str(runtime_db),
            "--sandbox-db",
            str(sandbox_db),
            "--scenario",
            scenario,
            "--worker-id",
            worker_id,
            "--lease-ttl",
            str(lease_ttl),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _setup_dbs(runtime_db: Path, sandbox_db: Path, user_input: str, seed_event: bool = False) -> str:
    async def _init() -> str:
        rt_db = SingleWriterSQLite(runtime_db)
        sb_db = SingleWriterSQLite(sandbox_db)
        store = RuntimeStore(rt_db)
        sandbox = SandboxStore(sb_db)
        try:
            await store.init_schema()
            await sandbox.init_schema()
            if seed_event:
                await sandbox.create_calendar_event(
                    idempotency_key="seed_evt_target",
                    title="Original Meeting",
                    start_time="2026-12-27T14:00:00Z",
                    end_time="2026-12-27T15:00:00Z",
                    event_id="evt_target",
                )
            cfg = ConfigSnapshot(
                base_url="https://api.openai.com/v1",
                model="gpt-4o-mini",
                temperature=0.0,
                prompt_version="v1.1",
                tool_schema_hash="crash-test",
            )
            run = await store.create_run(user_input, cfg)
            return run.id
        finally:
            rt_db.close()
            sb_db.close()

    return asyncio.run(_init())


@pytest.mark.parametrize(
    "scenario,tool_name,seed_event",
    [
        ("insert_email", "send_email", False),
        ("update_calendar", "update_calendar_event", True),
        ("delete_calendar", "delete_calendar_event", True),
    ],
)
@pytest.mark.parametrize(
    "crash_point",
    [
        CrashPoint.BEFORE_TOOL_STARTED,
        CrashPoint.AFTER_TOOL_STARTED_BEFORE_EXECUTE,
        CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
        CrashPoint.AFTER_TOOL_RETURN_BEFORE_SUCCEEDED,
    ],
)
def test_four_crash_points_zero_duplicate_crud_side_effects(
    tmp_path: Path,
    scenario: str,
    tool_name: str,
    seed_event: bool,
    crash_point: CrashPoint,
) -> None:
    """(INSERT | UPDATE | DELETE) x (4 个崩溃点) 的每一种组合在恢复后都必须保持零重复副作用。"""
    runtime_db = tmp_path / "runtime.db"
    sandbox_db = tmp_path / "sandbox.db"
    run_id = _setup_dbs(runtime_db, sandbox_db, f"Run {scenario}", seed_event=seed_event)

    # 1. Worker #1 在精确的目标崩溃点通过硬 os._exit(137) 崩溃。
    proc1 = _spawn_worker(
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario=scenario,
        worker_id="worker-crash-1",
        crash_point=crash_point,
        crash_tool=tool_name,
        lease_ttl=0.25,
    )
    assert proc1.returncode == 137, f"Expected exit 137, got {proc1.returncode}: {proc1.stderr}"

    # 2. 等待租约过期后，启动干净的 Worker #2 接管并恢复该 Run。
    time.sleep(0.35)
    proc2 = _spawn_worker(
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario=scenario,
        worker_id="worker-recover-2",
        lease_ttl=5.0,
    )
    assert proc2.returncode == 0, f"Recovery failed ({proc2.returncode}): {proc2.stderr}"

    # 3. 验证 Run 状态、事件日志、零重复副作用与 WAL 完整性。
    async def _verify() -> None:
        rt_db = SingleWriterSQLite(runtime_db)
        sb_db = SingleWriterSQLite(sandbox_db)
        store = RuntimeStore(rt_db)
        sandbox = SandboxStore(sb_db)
        try:
            assert await store.integrity_check() == ["ok"]
            assert await sandbox.integrity_check() == ["ok"]

            run = await store.get_run(run_id)
            assert run is not None
            assert run.status == RunStatus.SUCCEEDED

            events = await store.list_events(run_id)
            llm_responses = [e for e in events if e.event_type == EventType.LLM_RESPONDED]
            # 第 0 轮 LLM 响应已在崩溃前持久化，恢复时绝不能重复调用。
            assert len(llm_responses) == 2

            invs = await store.list_tool_invocations(run_id)
            assert len(invs) == 1
            if crash_point in (
                CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
                CrashPoint.AFTER_TOOL_RETURN_BEFORE_SUCCEEDED,
            ):
                assert invs[0].status == InvocationStatus.VERIFIED
                assert any(e.event_type == EventType.TOOL_VERIFIED for e in events)
            else:
                assert invs[0].status == InvocationStatus.SUCCEEDED

            # 对 sandbox.db 上 INSERT / UPDATE / DELETE 的严格零重复断言。
            if scenario == "insert_email":
                sent = await sandbox.list_emails("SENT")
                assert len(sent) == 1
            elif scenario == "update_calendar":
                evt = await sandbox.get_calendar_event("evt_target")
                assert evt is not None
                assert evt["title"] == "Updated Once"
                # 原始 version=1 -> 严格只更新一次至 version=2（绝不能变为 3）。
                assert evt["version"] == 2
            elif scenario == "delete_calendar":
                assert await sandbox.get_calendar_event("evt_target") is None
                ledger = await sandbox.list_ledger_entries()
                del_entries = [e for e in ledger if e["operation"] == "delete_calendar_event"]
                assert len(del_entries) == 1
        finally:
            rt_db.close()
            sb_db.close()

    asyncio.run(_verify())


def test_parallel_batch_mid_crash_recovers_without_duplicating_first_tool(tmp_path: Path) -> None:
    """第 0 轮并发发出 [send_email, create_calendar_event]；在 send_email 提交后崩溃 -> 零重复。"""
    runtime_db = tmp_path / "runtime.db"
    sandbox_db = tmp_path / "sandbox.db"
    run_id = _setup_dbs(runtime_db, sandbox_db, "Send email and book meeting")

    proc1 = _spawn_worker(
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario="parallel_batch",
        worker_id="worker-batch-1",
        crash_point=CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
        crash_tool="send_email",
        lease_ttl=0.25,
    )
    assert proc1.returncode == 137

    time.sleep(0.35)
    proc2 = _spawn_worker(
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario="parallel_batch",
        worker_id="worker-batch-2",
        lease_ttl=5.0,
    )
    assert proc2.returncode == 0, proc2.stderr

    async def _verify() -> None:
        rt_db = SingleWriterSQLite(runtime_db)
        sb_db = SingleWriterSQLite(sandbox_db)
        store = RuntimeStore(rt_db)
        sandbox = SandboxStore(sb_db)
        try:
            run = await store.get_run(run_id)
            assert run is not None and run.status == RunStatus.SUCCEEDED
            assert len(await sandbox.list_emails("SENT")) == 1
            assert len(await sandbox.list_calendar_events()) == 1

            invs = {i.tool_name: i for i in await store.list_tool_invocations(run_id)}
            assert invs["send_email"].status == InvocationStatus.VERIFIED
            assert invs["create_calendar_event"].status == InvocationStatus.SUCCEEDED

            events = await store.list_events(run_id)
            assert len([e for e in events if e.event_type == EventType.LLM_RESPONDED]) == 2
        finally:
            rt_db.close()
            sb_db.close()

    asyncio.run(_verify())


def test_manual_smtp_subprocess_crash_escalates_to_needs_human_reconcile(tmp_path: Path) -> None:
    """无 verify() 的不可逆工具在发送后崩溃 -> 绝不自动重试，必须升级给人工对账。"""
    runtime_db = tmp_path / "runtime.db"
    sandbox_db = tmp_path / "sandbox.db"
    run_id = _setup_dbs(runtime_db, sandbox_db, "Send via raw SMTP")

    proc1 = _spawn_worker(
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario="manual_smtp",
        worker_id="worker-smtp-1",
        crash_point=CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
        crash_tool="raw_smtp_send",
        lease_ttl=0.25,
    )
    assert proc1.returncode == 137

    time.sleep(0.35)
    proc2 = _spawn_worker(
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario="manual_smtp",
        worker_id="worker-smtp-2",
        lease_ttl=5.0,
    )
    assert proc2.returncode == 0, proc2.stderr

    async def _verify() -> None:
        rt_db = SingleWriterSQLite(runtime_db)
        sb_db = SingleWriterSQLite(sandbox_db)
        store = RuntimeStore(rt_db)
        sandbox = SandboxStore(sb_db)
        try:
            run = await store.get_run(run_id)
            assert run is not None and run.status == RunStatus.NEEDS_HUMAN_RECONCILE
            # 严格只有 Worker #1 发出的 1 封邮件；Worker #2 没有盲目重试。
            assert len(await sandbox.list_emails("SENT")) == 1
            invs = await store.list_tool_invocations(run_id)
            assert invs[0].status == InvocationStatus.UNKNOWN
        finally:
            rt_db.close()
            sb_db.close()

    asyncio.run(_verify())

"""Week 1 测试：SQLite WAL、单写并发、idempotency_ledger CRUD 与租约机制。"""

from __future__ import annotations

import asyncio
from pathlib import Path

from personal_agent.db import (
    ActionClass,
    ConfigSnapshot,
    EventType,
    RiskLevel,
    RunStatus,
    RuntimeStore,
    SandboxStore,
    SingleWriterSQLite,
)


def _sample_config() -> ConfigSnapshot:
    return ConfigSnapshot(
        base_url="https://api.openai.com/v1",
        model="gpt-4o-mini",
        temperature=0.0,
        prompt_version="v1.1",
        tool_schema_hash="abc123",
    )


def test_single_writer_concurrency_and_wal_integrity(tmp_path: Path) -> None:
    async def _run() -> None:
        db = SingleWriterSQLite(tmp_path / "runtime.db")
        store = RuntimeStore(db)
        try:
            await store.init_schema()
            # 并发发起 25 个 Run 创建请求，压测单写串行化能力。
            runs = await asyncio.gather(
                *[
                    store.create_run(f"task-{i}", _sample_config())
                    for i in range(25)
                ]
            )
            assert len({r.id for r in runs}) == 25

            # 压测单个 Run 上的并发事件追加（单调递增、无空洞的 seq）。
            target_id = runs[0].id
            await asyncio.gather(
                *[
                    store.record_llm_started(target_id, turn_index=i)
                    for i in range(20)
                ]
            )
            events = await store.list_events(target_id)
            assert [e.seq for e in events] == list(range(1, 22))
            assert await store.integrity_check() == ["ok"]
        finally:
            db.close()

    asyncio.run(_run())


def test_events_allow_reused_idempotency_key_across_lifecycle(tmp_path: Path) -> None:
    """回归保护：防止重现 V1.0 表结构中 events.idempotency_key 被设为 UNIQUE 的缺陷。"""

    async def _run() -> None:
        db = SingleWriterSQLite(tmp_path / "runtime.db")
        store = RuntimeStore(db)
        try:
            await store.init_schema()
            run = await store.create_run("send email", _sample_config())
            inv = await store.start_tool_invocation(
                run_id=run.id,
                turn_index=0,
                tool_call_id="call_1",
                tool_name="send_email",
                args={"recipient": "a@example.com"},
                action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
                risk_level=RiskLevel.HIGH,
            )
            await store.mark_tool_executing(inv.idempotency_key)
            await store.record_tool_succeeded(
                inv,
                {"ok": True},
                '{"ok":true}',
                verified=True,
            )
            events = await store.list_events(run.id)
            idem_events = [e for e in events if e.idempotency_key == inv.idempotency_key]
            assert [e.event_type for e in idem_events] == [
                EventType.TOOL_STARTED,
                EventType.TOOL_VERIFIED,
            ]
        finally:
            db.close()

    asyncio.run(_run())


def test_sandbox_idempotency_ledger_covers_insert_update_delete(tmp_path: Path) -> None:
    async def _run() -> None:
        db = SingleWriterSQLite(tmp_path / "sandbox.db")
        sandbox = SandboxStore(db)
        try:
            await sandbox.init_schema()

            # 1. INSERT 幂等性（send_email）
            r1 = await sandbox.send_email(
                idempotency_key="k_insert",
                sender="me@example.com",
                recipient="alice@example.com",
                subject="Hi",
                body="Hello",
            )
            r2 = await sandbox.send_email(
                idempotency_key="k_insert",
                sender="me@example.com",
                recipient="alice@example.com",
                subject="Hi",
                body="Hello",
            )
            assert r1 == r2
            assert len(await sandbox.list_emails("SENT")) == 1
            assert await sandbox.lookup_idempotency("k_insert") == r1

            # 2. UPDATE 幂等性（update_calendar_event：version 严格只递增一次）
            created = await sandbox.create_calendar_event(
                idempotency_key="k_create_evt",
                title="Sync",
                start_time="2026-12-27T10:00:00Z",
                end_time="2026-12-27T11:00:00Z",
                event_id="evt_fixed",
            )
            assert created["version"] == 1

            u1 = await sandbox.update_calendar_event(
                idempotency_key="k_update_evt",
                event_id="evt_fixed",
                title="Sync (Moved)",
            )
            u2 = await sandbox.update_calendar_event(
                idempotency_key="k_update_evt",
                event_id="evt_fixed",
                title="Sync (Moved)",
            )
            assert u1 == u2
            assert u1["version"] == 2
            evt = await sandbox.get_calendar_event("evt_fixed")
            assert evt is not None and evt["version"] == 2

            # 3. DELETE 幂等性（即使行已删除，账本仍可证明已执行）
            d1 = await sandbox.delete_calendar_event(
                idempotency_key="k_delete_evt",
                event_id="evt_fixed",
            )
            d2 = await sandbox.delete_calendar_event(
                idempotency_key="k_delete_evt",
                event_id="evt_fixed",
            )
            assert d1 == d2
            assert await sandbox.get_calendar_event("evt_fixed") is None
            assert await sandbox.lookup_idempotency("k_delete_evt") == d1
            assert await sandbox.integrity_check() == ["ok"]
        finally:
            db.close()

    asyncio.run(_run())


def test_worker_lease_mutual_exclusion_and_expiry_takeover(tmp_path: Path) -> None:
    async def _run() -> None:
        db = SingleWriterSQLite(tmp_path / "runtime.db")
        store = RuntimeStore(db)
        try:
            await store.init_schema()
            run = await store.create_run("race test", _sample_config())

            # 两个 Worker 竞争同一个 PENDING Run：严格只有一个胜出。
            c1, c2 = await asyncio.gather(
                store.claim_next_run("worker-A", lease_ttl_seconds=0.15),
                store.claim_next_run("worker-B", lease_ttl_seconds=0.15),
            )
            winners = [c for c in (c1, c2) if c is not None]
            assert len(winners) == 1
            first_owner = winners[0].lease_owner
            assert first_owner in ("worker-A", "worker-B")

            # 租约有效期内，其他 Worker 无法窃取该 Run。
            stolen_early = await store.claim_next_run("worker-C", lease_ttl_seconds=5.0)
            assert stolen_early is None

            # 等待租约过期后，worker-C 原子接管该 Run。
            await asyncio.sleep(0.22)
            reclaimed = await store.claim_next_run("worker-C", lease_ttl_seconds=5.0)
            assert reclaimed is not None
            assert reclaimed.id == run.id
            assert reclaimed.lease_owner == "worker-C"
            assert reclaimed.status == RunStatus.RUNNING

            # 旧持有者的续租请求此时必须失败。
            assert not await store.renew_lease(run.id, first_owner, lease_ttl_seconds=5.0)
            assert await store.renew_lease(run.id, "worker-C", lease_ttl_seconds=5.0)

            events = await store.list_events(run.id)
            assert [e.event_type for e in events] == [
                EventType.RUN_CREATED,
                EventType.RUN_STARTED,
                EventType.RUN_RESUMED,
            ]
        finally:
            db.close()

    asyncio.run(_run())

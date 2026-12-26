"""混合模式 SSE 推送器：DB events.seq 真相源 + 内存即时唤醒 + 短周期轮询兜底 + Last-Event-ID 补推。"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator

from fastapi import Request

from personal_agent.db.models import EventRecord, RunStatus
from personal_agent.db.runtime_store import RuntimeStore

TERMINAL_RUN_STATUSES = frozenset(
    {
        RunStatus.SUCCEEDED,
        RunStatus.FAILED,
        RunStatus.CANCELLED,
    }
)


def format_sse_event(ev: EventRecord) -> str:
    """将单条事件格式化为标准 SSE 帧（以 seq 作为 Last-Event-ID 游标）。"""
    data = {
        "id": ev.id,
        "run_id": ev.run_id,
        "seq": ev.seq,
        "turn_index": ev.turn_index,
        "step_id": ev.step_id,
        "event_type": ev.event_type.value,
        "payload": ev.payload,
        "idempotency_key": ev.idempotency_key,
        "created_at": ev.created_at,
    }
    encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return f"id: {ev.seq}\nevent: {ev.event_type.value}\ndata: {encoded}\n\n"


class RunEventBroadcaster:
    """进程内轻量事件唤醒总线（按 run_id 通知活跃 SSE 订阅者）。"""

    def __init__(self) -> None:
        self._waiters: dict[str, set[asyncio.Event]] = {}

    def subscribe(self, run_id: str) -> asyncio.Event:
        ev = asyncio.Event()
        self._waiters.setdefault(run_id, set()).add(ev)
        return ev

    def unsubscribe(self, run_id: str, ev: asyncio.Event) -> None:
        bucket = self._waiters.get(run_id)
        if bucket is None:
            return
        bucket.discard(ev)
        if not bucket:
            self._waiters.pop(run_id, None)

    def notify(self, run_id: str) -> None:
        bucket = self._waiters.get(run_id)
        if not bucket:
            return
        for waiter in list(bucket):
            waiter.set()

    def notify_all(self) -> None:
        for bucket in list(self._waiters.values()):
            for waiter in list(bucket):
                waiter.set()


async def stream_run_events(
    *,
    request: Request,
    store: RuntimeStore,
    broadcaster: RunEventBroadcaster,
    run_id: str,
    after_seq: int = 0,
    poll_interval_seconds: float = 0.3,
    heartbeat_interval_seconds: float = 15.0,
    close_on_terminal: bool = True,
) -> AsyncIterator[str]:
    """按 events.seq 增量推送事件流；断线重连后从 Last-Event-ID 精确续推且零丢失。"""
    last_seq = max(0, int(after_seq))
    waiter = broadcaster.subscribe(run_id)
    last_emit_at = time.monotonic()

    try:
        while True:
            # 必须在读取 DB 前 clear，防止读取期间并发写入丢失唤醒信号。
            waiter.clear()
            events = await store.list_events(run_id, after_seq=last_seq)
            if events:
                for ev in events:
                    yield format_sse_event(ev)
                    last_seq = ev.seq
                last_emit_at = time.monotonic()

            if close_on_terminal:
                run = await store.get_run(run_id)
                if run is None:
                    break
                if run.status in TERMINAL_RUN_STATUSES:
                    # 终态前最后再补扫一次，确保终态事件绝不遗漏。
                    tail = await store.list_events(run_id, after_seq=last_seq)
                    for ev in tail:
                        yield format_sse_event(ev)
                        last_seq = ev.seq
                    break

            if await request.is_disconnected():
                break

            try:
                await asyncio.wait_for(waiter.wait(), timeout=poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

            now_mono = time.monotonic()
            if now_mono - last_emit_at >= heartbeat_interval_seconds:
                yield ": keepalive\n\n"
                last_emit_at = now_mono
    finally:
        broadcaster.unsubscribe(run_id, waiter)

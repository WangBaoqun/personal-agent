"""runtime.db 事务状态存储（事件日志、Runs 与工具调用记录）。"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any, TypeVar

from personal_agent.db.models import (
    ActionClass,
    ApprovalRecord,
    ApprovalStatus,
    ConfigSnapshot,
    EventRecord,
    EventType,
    InvocationStatus,
    LLMResponse,
    MemoryRecord,
    MemoryScope,
    MemoryTier,
    RiskLevel,
    RunRecord,
    RunStatus,
    ScheduleKind,
    ScheduleRecord,
    TaintLevel,
    ToolInvocationRecord,
    TriggerType,
    canonical_json,
    extract_trusted_literals,
    make_idempotency_key,
    make_step_id,
    sha256_hex,
    utc_now_iso,
)
from personal_agent.db.schema import RUNTIME_SCHEMA_SQL
from personal_agent.db.sqlite import SingleWriterSQLite


def _row_to_run(row: sqlite3.Row) -> RunRecord:
    return RunRecord(
        id=row["id"],
        user_input=row["user_input"],
        status=RunStatus(row["status"]),
        trigger_type=TriggerType(row["trigger_type"]),
        trigger_id=row["trigger_id"],
        taint_level=TaintLevel(row["taint_level"]),
        trusted_literals=json.loads(row["trusted_literals_json"]),
        config_snapshot=ConfigSnapshot.from_json(row["config_snapshot_json"]),
        lease_owner=row["lease_owner"],
        lease_expires_at=row["lease_expires_at"],
        cancel_requested=bool(row["cancel_requested"]),
        token_used=int(row["token_used"]),
        max_tokens=int(row["max_tokens"]),
        step_count=int(row["step_count"]),
        max_steps=int(row["max_steps"]),
        approval_count=int(row["approval_count"]),
        max_approvals=int(row["max_approvals"]),
        error_message=row["error_message"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_event(row: sqlite3.Row) -> EventRecord:
    return EventRecord(
        id=int(row["id"]),
        run_id=row["run_id"],
        seq=int(row["seq"]),
        turn_index=row["turn_index"],
        step_id=row["step_id"],
        event_type=EventType(row["event_type"]),
        payload=json.loads(row["payload_json"]),
        idempotency_key=row["idempotency_key"],
        created_at=row["created_at"],
    )


def _row_to_invocation(row: sqlite3.Row) -> ToolInvocationRecord:
    return ToolInvocationRecord(
        idempotency_key=row["idempotency_key"],
        run_id=row["run_id"],
        turn_index=int(row["turn_index"]),
        tool_call_id=row["tool_call_id"],
        step_id=row["step_id"],
        tool_name=row["tool_name"],
        args=json.loads(row["args_json"]),
        args_hash=row["args_hash"],
        action_class=ActionClass(row["action_class"]),
        risk_level=RiskLevel(row["risk_level"]),
        status=InvocationStatus(row["status"]),
        result=json.loads(row["result_json"]) if row["result_json"] is not None else None,
        truncated_result_text=row["truncated_result_text"],
        error_message=row["error_message"],
        attempt_count=int(row["attempt_count"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_approval(row: sqlite3.Row) -> ApprovalRecord:
    return ApprovalRecord(
        id=row["id"],
        run_id=row["run_id"],
        step_id=row["step_id"],
        idempotency_key=row["idempotency_key"],
        tool_name=row["tool_name"],
        args=json.loads(row["args_json"]),
        args_hash=row["args_hash"],
        risk_level=RiskLevel(row["risk_level"]),
        risk_reason=row["risk_reason"],
        precondition=(
            json.loads(row["precondition_json"])
            if row["precondition_json"] is not None
            else None
        ),
        status=ApprovalStatus(row["status"]),
        expires_at=row["expires_at"],
        decided_by=row["decided_by"],
        decision_note=row["decision_note"],
        decided_at=row["decided_at"],
        created_at=row["created_at"],
    )


def _row_to_schedule(row: sqlite3.Row) -> ScheduleRecord:
    return ScheduleRecord(
        id=row["id"],
        kind=ScheduleKind(row["kind"]),
        target_run_id=row["target_run_id"],
        instruction=row["instruction"],
        target_url=row["target_url"],
        interval_seconds=int(row["interval_seconds"]) if row["interval_seconds"] is not None else None,
        next_run_at=row["next_run_at"],
        creator_trust=TaintLevel(row["creator_trust"]),
        last_dedup_key=row["last_dedup_key"],
        enabled=bool(row["enabled"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_memory(row: sqlite3.Row) -> MemoryRecord:
    return MemoryRecord(
        id=row["id"],
        tier=MemoryTier(row["tier"]),
        scope=MemoryScope(row["scope"]),
        content=row["content"],
        source_trust=TaintLevel(row["source_trust"]),
        source_run_id=row["source_run_id"],
        verified_by_user=bool(row["verified_by_user"]),
        created_at=row["created_at"],
    )


_T = TypeVar("_T")
_TX_TOUCHED_RUNS = threading.local()


def _append_event_in_tx(
    conn: sqlite3.Connection,
    run_id: str,
    event_type: EventType,
    payload: dict[str, Any],
    *,
    turn_index: int | None = None,
    step_id: str | None = None,
    idempotency_key: str | None = None,
    now_iso: str | None = None,
) -> int:
    ts = now_iso or utc_now_iso()
    row = conn.execute(
        "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM events WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    next_seq = int(row["next_seq"])
    conn.execute(
        """
        INSERT INTO events (run_id, seq, turn_index, step_id, event_type, payload_json, idempotency_key, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            next_seq,
            turn_index,
            step_id,
            event_type.value,
            canonical_json(payload),
            idempotency_key,
            ts,
        ),
    )
    touched: set[str] | None = getattr(_TX_TOUCHED_RUNS, "runs", None)
    if touched is not None:
        touched.add(run_id)
    return next_seq


class RuntimeStore:
    """基于 runtime.db 的高层原子持久化层。"""

    def __init__(self, db: SingleWriterSQLite) -> None:
        self.db = db
        self._event_listeners: list[Callable[[str], None]] = []

    def add_event_listener(self, listener: Callable[[str], None]) -> None:
        """注册事件落盘后的进程内通知回调（接收 run_id）。"""
        if listener not in self._event_listeners:
            self._event_listeners.append(listener)

    def remove_event_listener(self, listener: Callable[[str], None]) -> None:
        if listener in self._event_listeners:
            self._event_listeners.remove(listener)

    async def _write_tx(self, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        """在事务提交成功后触发所有进程内事件监听器，保证仅通知已提交事件。"""

        def _wrapped(conn: sqlite3.Connection) -> tuple[_T, set[str]]:
            touched: set[str] = set()
            _TX_TOUCHED_RUNS.runs = touched
            try:
                res = fn(conn)
            finally:
                _TX_TOUCHED_RUNS.runs = None
            return (res, touched)

        result, touched_runs = await self.db.write_transaction(_wrapped)
        if touched_runs and self._event_listeners:
            for rid in touched_runs:
                for listener in list(self._event_listeners):
                    try:
                        listener(rid)
                    except Exception:
                        pass
        return result

    async def init_schema(self) -> None:
        await self.db.execute_script(RUNTIME_SCHEMA_SQL)

    async def integrity_check(self) -> list[str]:
        return await self.db.integrity_check()

    async def create_run(
        self,
        user_input: str,
        config_snapshot: ConfigSnapshot,
        *,
        run_id: str | None = None,
        trigger_type: TriggerType = TriggerType.USER,
        trigger_id: str | None = None,
        taint_level: TaintLevel = TaintLevel.TRUSTED,
        trusted_literals: list[str] | None = None,
        max_steps: int = 20,
        max_tokens: int = 32000,
        max_approvals: int = 3,
        trace_context: dict[str, str] | None = None,
    ) -> RunRecord:
        rid = run_id or f"run_{uuid.uuid4().hex[:12]}"
        literals = (
            extract_trusted_literals(user_input)
            if trusted_literals is None
            else list(trusted_literals)
        )
        now = utc_now_iso()
        created_payload: dict[str, Any] = {
            "user_input": user_input,
            "trigger_type": trigger_type.value,
            "taint_level": taint_level.value,
        }
        if trace_context:
            created_payload["trace_context"] = dict(trace_context)

        def _tx(conn: sqlite3.Connection) -> RunRecord:
            conn.execute(
                """
                INSERT INTO runs (
                    id, user_input, status, trigger_type, trigger_id,
                    taint_level, trusted_literals_json, config_snapshot_json,
                    max_tokens, max_steps, max_approvals, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    user_input,
                    RunStatus.PENDING.value,
                    trigger_type.value,
                    trigger_id,
                    taint_level.value,
                    canonical_json(literals),
                    config_snapshot.to_json(),
                    max_tokens,
                    max_steps,
                    max_approvals,
                    now,
                    now,
                ),
            )
            _append_event_in_tx(
                conn,
                rid,
                EventType.RUN_CREATED,
                created_payload,
                now_iso=now,
            )
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (rid,)).fetchone()
            return _row_to_run(row)

        return await self._write_tx(_tx)

    async def claim_next_run(
        self,
        worker_id: str,
        lease_ttl_seconds: float = 30.0,
    ) -> RunRecord | None:
        """原子认领一个 PENDING 状态的 Run，或一个租约已过期的 RUNNING 状态 Run。"""
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        lease_until_iso = (now_dt + timedelta(seconds=lease_ttl_seconds)).isoformat()

        def _tx(conn: sqlite3.Connection) -> RunRecord | None:
            row = conn.execute(
                """
                UPDATE runs
                SET status = ?, lease_owner = ?, lease_expires_at = ?, updated_at = ?
                WHERE id IN (
                    SELECT id FROM runs
                    WHERE status = 'PENDING'
                       OR (status = 'RUNNING' AND lease_expires_at < ?)
                    ORDER BY created_at ASC
                    LIMIT 1
                )
                RETURNING *
                """,
                (
                    RunStatus.RUNNING.value,
                    worker_id,
                    lease_until_iso,
                    now_iso,
                    now_iso,
                ),
            ).fetchone()
            if row is None:
                return None

            run = _row_to_run(row)
            had_started = conn.execute(
                "SELECT 1 FROM events WHERE run_id = ? AND event_type = ? LIMIT 1",
                (run.id, EventType.RUN_STARTED.value),
            ).fetchone()
            ev_type = EventType.RUN_RESUMED if had_started else EventType.RUN_STARTED
            _append_event_in_tx(
                conn,
                run.id,
                ev_type,
                {"worker_id": worker_id, "lease_expires_at": lease_until_iso},
                now_iso=now_iso,
            )
            return run

        return await self._write_tx(_tx)

    async def renew_lease(
        self,
        run_id: str,
        worker_id: str,
        lease_ttl_seconds: float = 30.0,
    ) -> bool:
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        lease_until_iso = (now_dt + timedelta(seconds=lease_ttl_seconds)).isoformat()

        def _tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                """
                UPDATE runs
                SET lease_expires_at = ?, updated_at = ?
                WHERE id = ? AND lease_owner = ? AND status = 'RUNNING'
                """,
                (lease_until_iso, now_iso, run_id, worker_id),
            )
            return cur.rowcount == 1

        return await self._write_tx(_tx)

    async def request_cancel(self, run_id: str) -> bool:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "UPDATE runs SET cancel_requested = 1, updated_at = ? WHERE id = ?",
                (now, run_id),
            )
            return cur.rowcount == 1

        return await self._write_tx(_tx)

    async def get_run(self, run_id: str) -> RunRecord | None:
        def _q(conn: sqlite3.Connection) -> RunRecord | None:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            return _row_to_run(row) if row is not None else None

        return await self.db.read(_q)

    async def list_runs(
        self,
        *,
        status: RunStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RunRecord]:
        def _q(conn: sqlite3.Connection) -> list[RunRecord]:
            if status is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM runs
                    WHERE status = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (status.value, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM runs
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
            return [_row_to_run(r) for r in rows]

        return await self.db.read(_q)

    async def list_events(self, run_id: str, after_seq: int = 0) -> list[EventRecord]:
        def _q(conn: sqlite3.Connection) -> list[EventRecord]:
            rows = conn.execute(
                "SELECT * FROM events WHERE run_id = ? AND seq > ? ORDER BY seq ASC",
                (run_id, after_seq),
            ).fetchall()
            return [_row_to_event(r) for r in rows]

        return await self.db.read(_q)

    async def list_tool_invocations(self, run_id: str) -> list[ToolInvocationRecord]:
        def _q(conn: sqlite3.Connection) -> list[ToolInvocationRecord]:
            rows = conn.execute(
                "SELECT * FROM tool_invocations WHERE run_id = ? ORDER BY turn_index ASC, created_at ASC",
                (run_id,),
            ).fetchall()
            return [_row_to_invocation(r) for r in rows]

        return await self.db.read(_q)

    async def get_invocation(self, idempotency_key: str) -> ToolInvocationRecord | None:
        def _q(conn: sqlite3.Connection) -> ToolInvocationRecord | None:
            row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            return _row_to_invocation(row) if row is not None else None

        return await self.db.read(_q)

    async def record_llm_started(self, run_id: str, turn_index: int) -> int:
        def _tx(conn: sqlite3.Connection) -> int:
            return _append_event_in_tx(
                conn,
                run_id,
                EventType.LLM_STARTED,
                {"turn_index": turn_index},
                turn_index=turn_index,
            )

        return await self._write_tx(_tx)

    async def record_llm_responded(
        self,
        run_id: str,
        turn_index: int,
        response: LLMResponse,
    ) -> int:
        now = utc_now_iso()
        tool_calls_payload = [
            {
                "id": tc.id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": canonical_json(tc.arguments),
                },
            }
            for tc in response.tool_calls
        ]
        assistant_message: dict[str, Any] = {"role": "assistant", "content": response.content}
        if tool_calls_payload:
            assistant_message["tool_calls"] = tool_calls_payload

        payload = {
            "turn_index": turn_index,
            "assistant_message": assistant_message,
            "tool_calls": [
                {"id": tc.id, "name": tc.name, "arguments": tc.arguments}
                for tc in response.tool_calls
            ],
            "usage": {
                "prompt_tokens": response.prompt_tokens,
                "completion_tokens": response.completion_tokens,
                "total_tokens": response.total_tokens,
            },
            "model": response.raw_model,
        }

        def _tx(conn: sqlite3.Connection) -> int:
            seq = _append_event_in_tx(
                conn,
                run_id,
                EventType.LLM_RESPONDED,
                payload,
                turn_index=turn_index,
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE runs
                SET token_used = token_used + ?, step_count = step_count + 1, updated_at = ?
                WHERE id = ?
                """,
                (response.total_tokens, now, run_id),
            )
            return seq

        return await self._write_tx(_tx)

    async def record_llm_failed(self, run_id: str, turn_index: int, error_message: str) -> int:
        def _tx(conn: sqlite3.Connection) -> int:
            return _append_event_in_tx(
                conn,
                run_id,
                EventType.LLM_FAILED,
                {"turn_index": turn_index, "error": error_message},
                turn_index=turn_index,
            )

        return await self._write_tx(_tx)

    async def start_tool_invocation(
        self,
        *,
        run_id: str,
        turn_index: int,
        tool_call_id: str,
        tool_name: str,
        args: dict[str, Any],
        action_class: ActionClass,
        risk_level: RiskLevel,
    ) -> ToolInvocationRecord:
        step_id = make_step_id(turn_index, tool_call_id)
        idem_key = make_idempotency_key(run_id, step_id)
        args_str = canonical_json(args)
        args_hash = sha256_hex(args_str)
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> ToolInvocationRecord:
            conn.execute(
                """
                INSERT INTO tool_invocations (
                    idempotency_key, run_id, turn_index, tool_call_id, step_id,
                    tool_name, args_json, args_hash, action_class, risk_level,
                    status, attempt_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    idem_key,
                    run_id,
                    turn_index,
                    tool_call_id,
                    step_id,
                    tool_name,
                    args_str,
                    args_hash,
                    action_class.value,
                    risk_level.value,
                    InvocationStatus.STARTED.value,
                    now,
                    now,
                ),
            )
            _append_event_in_tx(
                conn,
                run_id,
                EventType.TOOL_STARTED,
                {
                    "tool_call_id": tool_call_id,
                    "tool_name": tool_name,
                    "args_hash": args_hash,
                    "action_class": action_class.value,
                    "risk_level": risk_level.value,
                },
                turn_index=turn_index,
                step_id=step_id,
                idempotency_key=idem_key,
                now_iso=now,
            )
            row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (idem_key,),
            ).fetchone()
            return _row_to_invocation(row)

        return await self._write_tx(_tx)

    async def mark_tool_executing(self, idempotency_key: str) -> ToolInvocationRecord:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> ToolInvocationRecord:
            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, attempt_count = attempt_count + 1, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (InvocationStatus.EXECUTING.value, now, idempotency_key),
            )
            row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            return _row_to_invocation(row)

        return await self._write_tx(_tx)

    async def record_tool_succeeded(
        self,
        invocation: ToolInvocationRecord,
        raw_result: dict[str, Any],
        truncated_text: str,
        *,
        elevate_taint: bool = False,
        verified: bool = False,
    ) -> ToolInvocationRecord:
        now = utc_now_iso()
        inv_status = InvocationStatus.VERIFIED if verified else InvocationStatus.SUCCEEDED
        ev_type = EventType.TOOL_VERIFIED if verified else EventType.TOOL_SUCCEEDED
        result_str = canonical_json(raw_result)

        def _tx(conn: sqlite3.Connection) -> ToolInvocationRecord:
            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, result_json = ?, truncated_result_text = ?, error_message = NULL, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (inv_status.value, result_str, truncated_text, now, invocation.idempotency_key),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                ev_type,
                {
                    "tool_call_id": invocation.tool_call_id,
                    "tool_name": invocation.tool_name,
                    "truncated_result_text": truncated_text,
                    "verified": verified,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            if elevate_taint:
                run_row = conn.execute(
                    "SELECT taint_level FROM runs WHERE id = ?",
                    (invocation.run_id,),
                ).fetchone()
                if run_row is not None and run_row["taint_level"] != TaintLevel.UNTRUSTED.value:
                    conn.execute(
                        "UPDATE runs SET taint_level = ?, updated_at = ? WHERE id = ?",
                        (TaintLevel.UNTRUSTED.value, now, invocation.run_id),
                    )
                    _append_event_in_tx(
                        conn,
                        invocation.run_id,
                        EventType.TAINT_ELEVATED,
                        {
                            "source_tool": invocation.tool_name,
                            "step_id": invocation.step_id,
                        },
                        turn_index=invocation.turn_index,
                        step_id=invocation.step_id,
                        idempotency_key=invocation.idempotency_key,
                        now_iso=now,
                    )
            row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (invocation.idempotency_key,),
            ).fetchone()
            return _row_to_invocation(row)

        return await self._write_tx(_tx)

    async def record_tool_failed(
        self,
        invocation: ToolInvocationRecord,
        error_message: str,
    ) -> ToolInvocationRecord:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> ToolInvocationRecord:
            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, error_message = ?, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (InvocationStatus.FAILED.value, error_message, now, invocation.idempotency_key),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.TOOL_FAILED,
                {
                    "tool_call_id": invocation.tool_call_id,
                    "tool_name": invocation.tool_name,
                    "error": error_message,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (invocation.idempotency_key,),
            ).fetchone()
            return _row_to_invocation(row)

        return await self._write_tx(_tx)

    async def record_tool_reconcile_unknown(
        self,
        invocation: ToolInvocationRecord,
        reason: str,
    ) -> None:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, error_message = ?, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (InvocationStatus.UNKNOWN.value, reason, now, invocation.idempotency_key),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.TOOL_RECONCILE_UNKNOWN,
                {
                    "tool_call_id": invocation.tool_call_id,
                    "tool_name": invocation.tool_name,
                    "reason": reason,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE runs
                SET status = ?, lease_owner = NULL, lease_expires_at = NULL,
                    error_message = ?, updated_at = ?
                WHERE id = ?
                """,
                (RunStatus.NEEDS_HUMAN_RECONCILE.value, reason, now, invocation.run_id),
            )

        await self._write_tx(_tx)

    async def resolve_human_reconcile(
        self,
        run_id: str,
        idempotency_key: str,
        *,
        already_executed: bool,
        result_payload: dict[str, Any] | None = None,
        truncated_text: str | None = None,
        error_message: str | None = None,
    ) -> None:
        """由操作员确认 MANUAL 对账模式下写操作的实际结果，并唤醒 Run。"""
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            inv_row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ? AND run_id = ?",
                (idempotency_key, run_id),
            ).fetchone()
            if inv_row is None:
                raise KeyError(f"Invocation {idempotency_key} not found for run {run_id}")
            inv = _row_to_invocation(inv_row)
            if inv.status != InvocationStatus.UNKNOWN:
                raise ValueError(f"Invocation {idempotency_key} is {inv.status}, expected UNKNOWN")

            if already_executed:
                res = result_payload or {"status": "confirmed_by_human"}
                txt = truncated_text or canonical_json(res)
                conn.execute(
                    """
                    UPDATE tool_invocations
                    SET status = ?, result_json = ?, truncated_result_text = ?, error_message = NULL, updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (InvocationStatus.VERIFIED.value, canonical_json(res), txt, now, idempotency_key),
                )
                _append_event_in_tx(
                    conn,
                    run_id,
                    EventType.TOOL_VERIFIED,
                    {
                        "tool_call_id": inv.tool_call_id,
                        "tool_name": inv.tool_name,
                        "truncated_result_text": txt,
                        "verified": True,
                        "verified_by": "HUMAN",
                    },
                    turn_index=inv.turn_index,
                    step_id=inv.step_id,
                    idempotency_key=idempotency_key,
                    now_iso=now,
                )
            else:
                err = error_message or "Confirmed not executed by human; aborted without auto-retry"
                conn.execute(
                    """
                    UPDATE tool_invocations
                    SET status = ?, error_message = ?, updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (InvocationStatus.FAILED.value, err, now, idempotency_key),
                )
                _append_event_in_tx(
                    conn,
                    run_id,
                    EventType.TOOL_FAILED,
                    {
                        "tool_call_id": inv.tool_call_id,
                        "tool_name": inv.tool_name,
                        "error": err,
                    },
                    turn_index=inv.turn_index,
                    step_id=inv.step_id,
                    idempotency_key=idempotency_key,
                    now_iso=now,
                )

            conn.execute(
                """
                UPDATE runs
                SET status = ?, error_message = NULL, updated_at = ?
                WHERE id = ? AND status = ?
                """,
                (RunStatus.PENDING.value, now, run_id, RunStatus.NEEDS_HUMAN_RECONCILE.value),
            )

        await self._write_tx(_tx)

    async def mark_run_succeeded(self, run_id: str, final_answer: str) -> None:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE runs
                SET status = ?, lease_owner = NULL, lease_expires_at = NULL,
                    error_message = NULL, updated_at = ?
                WHERE id = ?
                """,
                (RunStatus.SUCCEEDED.value, now, run_id),
            )
            _append_event_in_tx(
                conn,
                run_id,
                EventType.RUN_COMPLETED,
                {"final_answer": final_answer},
                now_iso=now,
            )

        await self._write_tx(_tx)

    async def mark_run_failed(self, run_id: str, error_message: str) -> None:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE runs
                SET status = ?, lease_owner = NULL, lease_expires_at = NULL,
                    error_message = ?, updated_at = ?
                WHERE id = ?
                """,
                (RunStatus.FAILED.value, error_message, now, run_id),
            )
            _append_event_in_tx(
                conn,
                run_id,
                EventType.RUN_FAILED,
                {"error": error_message},
                now_iso=now,
            )

        await self._write_tx(_tx)

    async def mark_run_cancelled(self, run_id: str) -> None:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE runs
                SET status = ?, lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE id = ?
                """,
                (RunStatus.CANCELLED.value, now, run_id),
            )
            _append_event_in_tx(
                conn,
                run_id,
                EventType.RUN_CANCELLED,
                {"reason": "cancel_requested"},
                now_iso=now,
            )

        await self._write_tx(_tx)

    # ------------------------------------------------------------------
    # HITL 审批生命周期（挂起、CAS 裁决、过期与防轰炸拒绝）
    # ------------------------------------------------------------------
    async def record_tool_rejected(
        self,
        invocation: ToolInvocationRecord,
        reason: str,
    ) -> ToolInvocationRecord:
        """因策略 DENY 或同目标重试拦截将单步调用标记为 REJECTED。"""
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> ToolInvocationRecord:
            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, error_message = ?, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (InvocationStatus.REJECTED.value, reason, now, invocation.idempotency_key),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.TOOL_FAILED,
                {
                    "tool_call_id": invocation.tool_call_id,
                    "tool_name": invocation.tool_name,
                    "error": reason,
                    "rejected": True,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (invocation.idempotency_key,),
            ).fetchone()
            return _row_to_invocation(row)

        return await self._write_tx(_tx)

    async def create_approval_and_suspend(
        self,
        invocation: ToolInvocationRecord,
        *,
        risk_reason: str,
        precondition: dict[str, Any] | None = None,
        ttl_seconds: float = 86400.0,
        expires_at: str | None = None,
    ) -> tuple[ToolInvocationRecord, ApprovalRecord | None, bool]:
        """原子校验 max_approvals 上限，写入审批记录并将 Run 挂起至 WAITING_APPROVAL。

        返回 (updated_invocation, approval_or_none, max_approvals_exceeded)。
        若触发防轰炸上限，则直接将 Run 置为 FAILED 并返回 (inv, None, True)。
        """
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        exp = expires_at or (now_dt + timedelta(seconds=ttl_seconds)).isoformat()
        aid = f"appr_{uuid.uuid4().hex[:12]}"
        precond_str = canonical_json(precondition) if precondition is not None else None

        def _tx(
            conn: sqlite3.Connection,
        ) -> tuple[ToolInvocationRecord, ApprovalRecord | None, bool]:
            run_row = conn.execute(
                "SELECT approval_count, max_approvals FROM runs WHERE id = ?",
                (invocation.run_id,),
            ).fetchone()
            if run_row is None:
                raise KeyError(f"Run not found: {invocation.run_id}")

            appr_count = int(run_row["approval_count"])
            max_appr = int(run_row["max_approvals"])
            if appr_count >= max_appr:
                reason = f"MAX_APPROVALS_EXCEEDED ({appr_count}/{max_appr})"
                conn.execute(
                    """
                    UPDATE tool_invocations
                    SET status = ?, error_message = ?, updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (InvocationStatus.REJECTED.value, reason, now, invocation.idempotency_key),
                )
                _append_event_in_tx(
                    conn,
                    invocation.run_id,
                    EventType.TOOL_FAILED,
                    {
                        "tool_call_id": invocation.tool_call_id,
                        "tool_name": invocation.tool_name,
                        "error": reason,
                        "rejected": True,
                    },
                    turn_index=invocation.turn_index,
                    step_id=invocation.step_id,
                    idempotency_key=invocation.idempotency_key,
                    now_iso=now,
                )
                conn.execute(
                    """
                    UPDATE runs
                    SET status = ?, lease_owner = NULL, lease_expires_at = NULL,
                        error_message = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (RunStatus.FAILED.value, reason, now, invocation.run_id),
                )
                _append_event_in_tx(
                    conn,
                    invocation.run_id,
                    EventType.RUN_FAILED,
                    {"error": reason},
                    now_iso=now,
                )
                inv_row = conn.execute(
                    "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                    (invocation.idempotency_key,),
                ).fetchone()
                return (_row_to_invocation(inv_row), None, True)

            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (InvocationStatus.WAITING_APPROVAL.value, now, invocation.idempotency_key),
            )
            conn.execute(
                """
                INSERT INTO approvals (
                    id, run_id, step_id, idempotency_key, tool_name,
                    args_json, args_hash, risk_level, risk_reason,
                    precondition_json, status, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    invocation.run_id,
                    invocation.step_id,
                    invocation.idempotency_key,
                    invocation.tool_name,
                    canonical_json(invocation.args),
                    invocation.args_hash,
                    invocation.risk_level.value,
                    risk_reason,
                    precond_str,
                    ApprovalStatus.PENDING.value,
                    exp,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE runs
                SET status = ?, approval_count = approval_count + 1,
                    lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE id = ?
                """,
                (RunStatus.WAITING_APPROVAL.value, now, invocation.run_id),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.APPROVAL_REQUESTED,
                {
                    "approval_id": aid,
                    "tool_call_id": invocation.tool_call_id,
                    "tool_name": invocation.tool_name,
                    "args_hash": invocation.args_hash,
                    "risk_level": invocation.risk_level.value,
                    "risk_reason": risk_reason,
                    "expires_at": exp,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.RUN_SUSPENDED,
                {"reason": "WAITING_APPROVAL", "approval_id": aid},
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            inv_row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (invocation.idempotency_key,),
            ).fetchone()
            appr_row = conn.execute(
                "SELECT * FROM approvals WHERE id = ?",
                (aid,),
            ).fetchone()
            return (_row_to_invocation(inv_row), _row_to_approval(appr_row), False)

        return await self._write_tx(_tx)

    async def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        def _q(conn: sqlite3.Connection) -> ApprovalRecord | None:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return _row_to_approval(row) if row is not None else None

        return await self.db.read(_q)

    async def get_approval_by_idempotency_key(
        self, idempotency_key: str
    ) -> ApprovalRecord | None:
        def _q(conn: sqlite3.Connection) -> ApprovalRecord | None:
            row = conn.execute(
                """
                SELECT * FROM approvals
                WHERE idempotency_key = ?
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (idempotency_key,),
            ).fetchone()
            return _row_to_approval(row) if row is not None else None

        return await self.db.read(_q)

    async def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        run_id: str | None = None,
    ) -> list[ApprovalRecord]:
        def _q(conn: sqlite3.Connection) -> list[ApprovalRecord]:
            clauses: list[str] = []
            params: list[Any] = []
            if status is not None:
                clauses.append("status = ?")
                params.append(status.value)
            if run_id is not None:
                clauses.append("run_id = ?")
                params.append(run_id)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM approvals {where} ORDER BY created_at ASC",
                tuple(params),
            ).fetchall()
            return [_row_to_approval(r) for r in rows]

        return await self.db.read(_q)

    async def decide_approval(
        self,
        approval_id: str,
        *,
        approve: bool,
        decided_by: str = "user",
        decision_note: str | None = None,
        now_iso: str | None = None,
    ) -> ApprovalRecord | None:
        """原子 CAS 裁决审批：仅允许 PENDING 且未过期的记录成功状态迁移。

        若审批已被处理或已过期，返回 None 且不产生任何副作用。
        """
        now = now_iso or utc_now_iso()
        target_status = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED

        def _tx(conn: sqlite3.Connection) -> ApprovalRecord | None:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
                WHERE id = ? AND status = 'PENDING' AND expires_at > ?
                """,
                (target_status.value, decided_by, decision_note, now, approval_id, now),
            )
            if cur.rowcount != 1:
                return None

            appr_row = conn.execute(
                "SELECT * FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            appr = _row_to_approval(appr_row)
            inv_row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (appr.idempotency_key,),
            ).fetchone()
            turn_index = int(inv_row["turn_index"]) if inv_row is not None else None
            tool_call_id = str(inv_row["tool_call_id"]) if inv_row is not None else ""

            _append_event_in_tx(
                conn,
                appr.run_id,
                EventType.APPROVAL_DECIDED,
                {
                    "approval_id": appr.id,
                    "decision": target_status.value,
                    "decided_by": decided_by,
                    "decision_note": decision_note,
                    "tool_call_id": tool_call_id,
                    "tool_name": appr.tool_name,
                },
                turn_index=turn_index,
                step_id=appr.step_id,
                idempotency_key=appr.idempotency_key,
                now_iso=now,
            )

            if not approve:
                rej_msg = f"APPROVAL_REJECTED by {decided_by}" + (
                    f": {decision_note}" if decision_note else ""
                )
                conn.execute(
                    """
                    UPDATE tool_invocations
                    SET status = ?, error_message = ?, updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (InvocationStatus.REJECTED.value, rej_msg, now, appr.idempotency_key),
                )

            conn.execute(
                """
                UPDATE runs
                SET status = ?, updated_at = ?
                WHERE id = ? AND status = ?
                """,
                (RunStatus.PENDING.value, now, appr.run_id, RunStatus.WAITING_APPROVAL.value),
            )
            return appr

        return await self._write_tx(_tx)

    async def expire_pending_approvals(
        self, now_iso: str | None = None
    ) -> list[ApprovalRecord]:
        """原子过期所有已超过 expires_at 的 PENDING 审批，并唤醒对应 Run 处理失败。"""
        now = now_iso or utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> list[ApprovalRecord]:
            due_rows = conn.execute(
                """
                SELECT id FROM approvals
                WHERE status = 'PENDING' AND expires_at <= ?
                ORDER BY expires_at ASC
                """,
                (now,),
            ).fetchall()
            expired: list[ApprovalRecord] = []
            for r in due_rows:
                aid = str(r["id"])
                cur = conn.execute(
                    """
                    UPDATE approvals
                    SET status = ?, decided_at = ?
                    WHERE id = ? AND status = 'PENDING' AND expires_at <= ?
                    """,
                    (ApprovalStatus.EXPIRED.value, now, aid, now),
                )
                if cur.rowcount != 1:
                    continue
                appr = _row_to_approval(
                    conn.execute("SELECT * FROM approvals WHERE id = ?", (aid,)).fetchone()
                )
                inv_row = conn.execute(
                    "SELECT turn_index, tool_call_id FROM tool_invocations WHERE idempotency_key = ?",
                    (appr.idempotency_key,),
                ).fetchone()
                turn_index = int(inv_row["turn_index"]) if inv_row is not None else None
                tool_call_id = str(inv_row["tool_call_id"]) if inv_row is not None else ""

                conn.execute(
                    """
                    UPDATE tool_invocations
                    SET status = ?, error_message = ?, updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (
                        InvocationStatus.REJECTED.value,
                        "APPROVAL_EXPIRED",
                        now,
                        appr.idempotency_key,
                    ),
                )
                _append_event_in_tx(
                    conn,
                    appr.run_id,
                    EventType.APPROVAL_EXPIRED,
                    {
                        "approval_id": appr.id,
                        "tool_call_id": tool_call_id,
                        "tool_name": appr.tool_name,
                        "expires_at": appr.expires_at,
                    },
                    turn_index=turn_index,
                    step_id=appr.step_id,
                    idempotency_key=appr.idempotency_key,
                    now_iso=now,
                )
                conn.execute(
                    """
                    UPDATE runs
                    SET status = ?, updated_at = ?
                    WHERE id = ? AND status = ?
                    """,
                    (RunStatus.PENDING.value, now, appr.run_id, RunStatus.WAITING_APPROVAL.value),
                )
                expired.append(appr)
            return expired

        return await self._write_tx(_tx)

    # ------------------------------------------------------------------
    # 跨天定时调度与 Durable Timer（含重启去重与强制污点继承）
    # ------------------------------------------------------------------
    async def create_schedule(
        self,
        *,
        kind: ScheduleKind,
        instruction: str,
        next_run_at: str,
        creator_trust: TaintLevel,
        target_run_id: str | None = None,
        target_url: str | None = None,
        interval_seconds: int | None = None,
        schedule_id: str | None = None,
    ) -> ScheduleRecord:
        sid = schedule_id or f"sched_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> ScheduleRecord:
            conn.execute(
                """
                INSERT INTO schedules (
                    id, kind, target_run_id, instruction, target_url,
                    interval_seconds, next_run_at, creator_trust,
                    last_dedup_key, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?)
                """,
                (
                    sid,
                    kind.value,
                    target_run_id,
                    instruction,
                    target_url,
                    interval_seconds,
                    next_run_at,
                    creator_trust.value,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (sid,)).fetchone()
            return _row_to_schedule(row)

        return await self._write_tx(_tx)

    async def get_schedule(self, schedule_id: str) -> ScheduleRecord | None:
        def _q(conn: sqlite3.Connection) -> ScheduleRecord | None:
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            return _row_to_schedule(row) if row is not None else None

        return await self.db.read(_q)

    async def list_schedules(
        self,
        *,
        enabled_only: bool = False,
        kind: ScheduleKind | None = None,
    ) -> list[ScheduleRecord]:
        def _q(conn: sqlite3.Connection) -> list[ScheduleRecord]:
            clauses: list[str] = []
            params: list[Any] = []
            if enabled_only:
                clauses.append("enabled = 1")
            if kind is not None:
                clauses.append("kind = ?")
                params.append(kind.value)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM schedules {where} ORDER BY next_run_at ASC",
                tuple(params),
            ).fetchall()
            return [_row_to_schedule(r) for r in rows]

        return await self.db.read(_q)

    async def disable_schedule(self, schedule_id: str) -> bool:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "UPDATE schedules SET enabled = 0, updated_at = ? WHERE id = ?",
                (now, schedule_id),
            )
            return cur.rowcount == 1

        return await self._write_tx(_tx)

    async def suspend_run_for_timer(
        self,
        invocation: ToolInvocationRecord,
        *,
        wake_at: str,
        instruction: str,
        creator_trust: TaintLevel,
        raw_result: dict[str, Any],
        truncated_text: str,
        schedule_id: str | None = None,
    ) -> tuple[ToolInvocationRecord, ScheduleRecord]:
        """原子完成 set_timer 工具调用、注册 RUN_TIMER 并挂起 Run 至 WAITING_TIMER（释放租约）。"""
        sid = schedule_id or f"timer_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        enriched_result = dict(raw_result)
        enriched_result.setdefault("timer_id", sid)
        enriched_result.setdefault("wake_at", wake_at)
        res_str = canonical_json(enriched_result)
        trunc = truncated_text

        def _tx(conn: sqlite3.Connection) -> tuple[ToolInvocationRecord, ScheduleRecord]:
            conn.execute(
                """
                UPDATE tool_invocations
                SET status = ?, result_json = ?, truncated_result_text = ?, error_message = NULL, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (InvocationStatus.SUCCEEDED.value, res_str, trunc, now, invocation.idempotency_key),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.TOOL_SUCCEEDED,
                {
                    "tool_call_id": invocation.tool_call_id,
                    "tool_name": invocation.tool_name,
                    "truncated_result_text": trunc,
                    "verified": False,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            conn.execute(
                """
                INSERT INTO schedules (
                    id, kind, target_run_id, instruction, target_url,
                    interval_seconds, next_run_at, creator_trust,
                    last_dedup_key, enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, NULL, 1, ?, ?)
                """,
                (
                    sid,
                    ScheduleKind.RUN_TIMER.value,
                    invocation.run_id,
                    instruction,
                    wake_at,
                    creator_trust.value,
                    now,
                    now,
                ),
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.TIMER_SET,
                {
                    "schedule_id": sid,
                    "wake_at": wake_at,
                    "instruction": instruction,
                },
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            _append_event_in_tx(
                conn,
                invocation.run_id,
                EventType.RUN_SUSPENDED,
                {"reason": "WAITING_TIMER", "schedule_id": sid, "wake_at": wake_at},
                turn_index=invocation.turn_index,
                step_id=invocation.step_id,
                idempotency_key=invocation.idempotency_key,
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE runs
                SET status = ?, lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE id = ?
                """,
                (RunStatus.WAITING_TIMER.value, now, invocation.run_id),
            )
            inv_row = conn.execute(
                "SELECT * FROM tool_invocations WHERE idempotency_key = ?",
                (invocation.idempotency_key,),
            ).fetchone()
            sched_row = conn.execute(
                "SELECT * FROM schedules WHERE id = ?",
                (sid,),
            ).fetchone()
            return (_row_to_invocation(inv_row), _row_to_schedule(sched_row))

        return await self._write_tx(_tx)

    async def fire_due_schedules(
        self,
        config_snapshot: ConfigSnapshot,
        *,
        now_iso: str | None = None,
        max_steps: int = 20,
        max_tokens: int = 32000,
        max_approvals: int = 3,
        trace_context: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """原子触发所有到期调度项，利用 last_dedup_key 防重启重复触发，并强制继承 creator_trust。"""
        now_dt = (
            datetime.fromisoformat(now_iso)
            if now_iso is not None
            else datetime.now(timezone.utc)
        )
        now = now_dt.isoformat()

        def _tx(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT * FROM schedules
                WHERE enabled = 1 AND next_run_at <= ?
                ORDER BY next_run_at ASC
                """,
                (now,),
            ).fetchall()
            fired: list[dict[str, Any]] = []
            for r in rows:
                sched = _row_to_schedule(r)
                dedup_key = f"{sched.id}:{sched.next_run_at}"
                if sched.last_dedup_key == dedup_key:
                    continue

                if sched.kind == ScheduleKind.RUN_TIMER:
                    assert sched.target_run_id is not None
                    conn.execute(
                        """
                        UPDATE schedules
                        SET enabled = 0, last_dedup_key = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (dedup_key, now, sched.id),
                    )
                    cur = conn.execute(
                        """
                        UPDATE runs
                        SET status = ?, updated_at = ?
                        WHERE id = ? AND status = ?
                        """,
                        (
                            RunStatus.PENDING.value,
                            now,
                            sched.target_run_id,
                            RunStatus.WAITING_TIMER.value,
                        ),
                    )
                    if cur.rowcount == 1:
                        _append_event_in_tx(
                            conn,
                            sched.target_run_id,
                            EventType.TIMER_FIRED,
                            {
                                "schedule_id": sched.id,
                                "scheduled_for": sched.next_run_at,
                                "fired_at": now,
                                "instruction": sched.instruction,
                            },
                            now_iso=now,
                        )
                        fired.append(
                            {
                                "schedule_id": sched.id,
                                "kind": sched.kind.value,
                                "run_id": sched.target_run_id,
                                "action": "RESUMED_TIMER",
                            }
                        )
                    continue

                # WATCH_PAGE / CRON_TASK -> 创建新 Run，严格继承 creator_trust。
                # 安全防线：若 creator_trust 为 UNTRUSTED，禁止从注入的 instruction 提取 trusted_literals。
                new_run_id = f"run_{uuid.uuid4().hex[:12]}"
                inherited_trust = sched.creator_trust
                literals = (
                    extract_trusted_literals(sched.instruction)
                    if inherited_trust == TaintLevel.TRUSTED
                    else []
                )
                conn.execute(
                    """
                    INSERT INTO runs (
                        id, user_input, status, trigger_type, trigger_id,
                        taint_level, trusted_literals_json, config_snapshot_json,
                        max_tokens, max_steps, max_approvals, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_run_id,
                        sched.instruction,
                        RunStatus.PENDING.value,
                        TriggerType.SCHEDULE.value,
                        sched.id,
                        inherited_trust.value,
                        canonical_json(literals),
                        config_snapshot.to_json(),
                        max_tokens,
                        max_steps,
                        max_approvals,
                        now,
                        now,
                    ),
                )
                sched_created_payload: dict[str, Any] = {
                    "user_input": sched.instruction,
                    "trigger_type": TriggerType.SCHEDULE.value,
                    "trigger_id": sched.id,
                    "taint_level": inherited_trust.value,
                    "target_url": sched.target_url,
                }
                if trace_context:
                    sched_created_payload["trace_context"] = dict(trace_context)
                _append_event_in_tx(
                    conn,
                    new_run_id,
                    EventType.RUN_CREATED,
                    sched_created_payload,
                    now_iso=now,
                )

                if sched.interval_seconds is not None and sched.interval_seconds > 0:
                    next_dt = now_dt + timedelta(seconds=sched.interval_seconds)
                    conn.execute(
                        """
                        UPDATE schedules
                        SET next_run_at = ?, last_dedup_key = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (next_dt.isoformat(), dedup_key, now, sched.id),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE schedules
                        SET enabled = 0, last_dedup_key = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (dedup_key, now, sched.id),
                    )

                fired.append(
                    {
                        "schedule_id": sched.id,
                        "kind": sched.kind.value,
                        "run_id": new_run_id,
                        "taint_level": inherited_trust.value,
                        "action": "SPAWNED_RUN",
                    }
                )
            return fired

        return await self._write_tx(_tx)

    # ------------------------------------------------------------------
    # 分层隔离记忆（防 Label Creep 永久污染 + 用户显式晋升）
    # ------------------------------------------------------------------
    async def save_memory(
        self,
        *,
        content: str,
        scope: MemoryScope,
        source_run_id: str,
        source_trust: TaintLevel,
        memory_id: str | None = None,
    ) -> MemoryRecord:
        """写入分层记忆：UNTRUSTED 来源强制落入 UNTRUSTED_EXTERNAL_NOTE，禁止直接写入可信层。"""
        mid = memory_id or f"mem_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        tier = (
            MemoryTier.TRUSTED_USER_FACT
            if source_trust == TaintLevel.TRUSTED
            else MemoryTier.UNTRUSTED_EXTERNAL_NOTE
        )

        def _tx(conn: sqlite3.Connection) -> MemoryRecord:
            conn.execute(
                """
                INSERT INTO memories (
                    id, tier, scope, content, source_trust, source_run_id, verified_by_user, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    mid,
                    tier.value,
                    scope.value,
                    content,
                    source_trust.value,
                    source_run_id,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (mid,)).fetchone()
            return _row_to_memory(row)

        return await self._write_tx(_tx)

    async def get_memory(self, memory_id: str) -> MemoryRecord | None:
        def _q(conn: sqlite3.Connection) -> MemoryRecord | None:
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            return _row_to_memory(row) if row is not None else None

        return await self.db.read(_q)

    async def list_memories(self, *, tier: MemoryTier | None = None) -> list[MemoryRecord]:
        def _q(conn: sqlite3.Connection) -> list[MemoryRecord]:
            if tier is not None:
                rows = conn.execute(
                    "SELECT * FROM memories WHERE tier = ? ORDER BY created_at DESC",
                    (tier.value,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM memories ORDER BY created_at DESC"
                ).fetchall()
            return [_row_to_memory(r) for r in rows]

        return await self.db.read(_q)

    async def search_memories(
        self,
        *,
        query: str | None = None,
        scope: MemoryScope | None = None,
        include_untrusted: bool = False,
        limit: int = 20,
    ) -> list[MemoryRecord]:
        """检索记忆：默认仅加载 TRUSTED_USER_FACT（不触发污点升级）；开启 include_untrusted 时优先返回可信层。"""

        def _q(conn: sqlite3.Connection) -> list[MemoryRecord]:
            clauses: list[str] = []
            params: list[Any] = []
            if not include_untrusted:
                clauses.append("tier = ?")
                params.append(MemoryTier.TRUSTED_USER_FACT.value)
            if scope is not None:
                clauses.append("scope = ?")
                params.append(scope.value)
            if query:
                clauses.append("LOWER(content) LIKE ?")
                params.append(f"%{query.strip().lower()}%")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""
                SELECT * FROM memories
                {where}
                ORDER BY
                    CASE tier WHEN 'TRUSTED_USER_FACT' THEN 0 ELSE 1 END ASC,
                    created_at DESC
                LIMIT ?
                """,
                tuple(params) + (limit,),
            ).fetchall()
            return [_row_to_memory(r) for r in rows]

        return await self.db.read(_q)

    async def verify_and_promote_memory(self, memory_id: str) -> MemoryRecord | None:
        """用户显式确认降级/晋升（Declassification）：将外部笔记晋升为 TRUSTED_USER_FACT。"""

        def _tx(conn: sqlite3.Connection) -> MemoryRecord | None:
            cur = conn.execute(
                """
                UPDATE memories
                SET tier = ?, verified_by_user = 1
                WHERE id = ?
                """,
                (MemoryTier.TRUSTED_USER_FACT.value, memory_id),
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            return _row_to_memory(row)

        return await self._write_tx(_tx)

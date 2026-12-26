"""runtime.db 事务状态存储（事件日志、Runs 与工具调用记录）。"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from personal_agent.db.models import (
    ActionClass,
    ConfigSnapshot,
    EventRecord,
    EventType,
    InvocationStatus,
    LLMResponse,
    RiskLevel,
    RunRecord,
    RunStatus,
    TaintLevel,
    ToolInvocationRecord,
    TriggerType,
    canonical_json,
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
    return next_seq


class RuntimeStore:
    """基于 runtime.db 的高层原子持久化层。"""

    def __init__(self, db: SingleWriterSQLite) -> None:
        self.db = db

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
    ) -> RunRecord:
        rid = run_id or f"run_{uuid.uuid4().hex[:12]}"
        literals = trusted_literals or []
        now = utc_now_iso()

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
                {
                    "user_input": user_input,
                    "trigger_type": trigger_type.value,
                    "taint_level": taint_level.value,
                },
                now_iso=now,
            )
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (rid,)).fetchone()
            return _row_to_run(row)

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

    async def request_cancel(self, run_id: str) -> bool:
        now = utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                "UPDATE runs SET cancel_requested = 1, updated_at = ? WHERE id = ?",
                (now, run_id),
            )
            return cur.rowcount == 1

        return await self.db.write_transaction(_tx)

    async def get_run(self, run_id: str) -> RunRecord | None:
        def _q(conn: sqlite3.Connection) -> RunRecord | None:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            return _row_to_run(row) if row is not None else None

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

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

    async def record_llm_failed(self, run_id: str, turn_index: int, error_message: str) -> int:
        def _tx(conn: sqlite3.Connection) -> int:
            return _append_event_in_tx(
                conn,
                run_id,
                EventType.LLM_FAILED,
                {"turn_index": turn_index, "error": error_message},
                turn_index=turn_index,
            )

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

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

        return await self.db.write_transaction(_tx)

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

        await self.db.write_transaction(_tx)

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

        await self.db.write_transaction(_tx)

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

        await self.db.write_transaction(_tx)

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

        await self.db.write_transaction(_tx)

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

        await self.db.write_transaction(_tx)

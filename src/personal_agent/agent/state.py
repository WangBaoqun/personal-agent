"""事件溯源状态折叠：从事件日志中确定性重建消息列表与待处理工具调用。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from personal_agent.db.models import (
    EventRecord,
    EventType,
    InvocationStatus,
    RunRecord,
    ToolCallSpec,
    ToolInvocationRecord,
    canonical_json,
    make_step_id,
)
from personal_agent.db.runtime_store import RuntimeStore

TERMINAL_INVOCATION_STATUSES = frozenset(
    {
        InvocationStatus.SUCCEEDED,
        InvocationStatus.VERIFIED,
        InvocationStatus.FAILED,
        InvocationStatus.REJECTED,
    }
)

DEFAULT_SYSTEM_PROMPT = (
    "You are Personal Agent V1.1, a careful personal assistant managing emails, calendar events, "
    "and watched web pages. Use available tools accurately and concisely."
)


@dataclass(slots=True)
class RunState:
    run: RunRecord
    events: list[EventRecord]
    messages: list[dict[str, Any]]
    next_turn_index: int
    current_turn_index: int | None
    pending_tool_calls: list[ToolCallSpec]
    invocations_by_step: dict[str, ToolInvocationRecord]


def fold_run_state(
    run: RunRecord,
    events: list[EventRecord],
    invocations: list[ToolInvocationRecord],
    *,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
) -> RunState:
    """纯函数：将已持久化的 events 与 tool_invocations 折叠为 OpenAI 消息列表与待办工作。"""
    invocations_by_step = {inv.step_id: inv for inv in invocations}
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": run.user_input},
    ]

    last_turn_index = -1
    latest_turn_tool_calls: list[ToolCallSpec] = []

    for ev in events:
        if ev.event_type == EventType.TIMER_FIRED:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"[TIMER_FIRED] Durable timer '{ev.payload.get('schedule_id')}' "
                        f"fired at {ev.payload.get('fired_at')}. "
                        f"Follow-up instruction: {ev.payload.get('instruction', '')}"
                    ),
                }
            )
            continue
        if ev.event_type != EventType.LLM_RESPONDED:
            continue
        turn_idx = int(ev.payload["turn_index"])
        last_turn_index = max(last_turn_index, turn_idx)
        assistant_msg = ev.payload["assistant_message"]
        messages.append(assistant_msg)

        turn_calls = [
            ToolCallSpec(
                id=tc["id"],
                name=tc["name"],
                arguments=tc["arguments"],
            )
            for tc in ev.payload.get("tool_calls", [])
        ]
        latest_turn_tool_calls = turn_calls

        # 为本轮已进入终态的工具调用按确定顺序追加 tool 响应消息。
        for tc in turn_calls:
            step_id = make_step_id(turn_idx, tc.id)
            inv = invocations_by_step.get(step_id)
            if inv is None or inv.status not in TERMINAL_INVOCATION_STATUSES:
                continue
            if inv.status in (InvocationStatus.SUCCEEDED, InvocationStatus.VERIFIED):
                content = inv.truncated_result_text or canonical_json(inv.result or {})
            else:
                content = canonical_json(
                    {
                        "ok": False,
                        "status": inv.status.value,
                        "error": inv.error_message or "Tool execution failed",
                    }
                )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": content,
                }
            )

    # 找出最近一次 LLM_RESPONDED 轮次中尚未进入终态的工具调用。
    pending_tool_calls: list[ToolCallSpec] = []
    if last_turn_index >= 0 and latest_turn_tool_calls:
        for tc in latest_turn_tool_calls:
            step_id = make_step_id(last_turn_index, tc.id)
            inv = invocations_by_step.get(step_id)
            if inv is None or inv.status not in TERMINAL_INVOCATION_STATUSES:
                pending_tool_calls.append(tc)

    return RunState(
        run=run,
        events=events,
        messages=messages,
        next_turn_index=last_turn_index + 1,
        current_turn_index=last_turn_index if last_turn_index >= 0 else None,
        pending_tool_calls=pending_tool_calls,
        invocations_by_step=invocations_by_step,
    )


async def rebuild_run_state(
    store: RuntimeStore,
    run_id: str,
    *,
    system_prompt: str = DEFAULT_SYSTEM_PROMPT,
) -> RunState:
    run = await store.get_run(run_id)
    if run is None:
        raise KeyError(f"Run not found: {run_id}")
    events = await store.list_events(run_id)
    invocations = await store.list_tool_invocations(run_id)
    return fold_run_state(run, events, invocations, system_prompt=system_prompt)

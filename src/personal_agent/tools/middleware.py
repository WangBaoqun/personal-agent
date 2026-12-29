"""Tool Middleware：策略矩阵收口、动态风险/参数溯源、幂等核实与 HITL 审批生命周期。"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from opentelemetry.trace import Status, StatusCode

from personal_agent.db.models import (
    ActionClass,
    ApprovalStatus,
    InvocationStatus,
    PolicyAction,
    PolicyMode,
    RiskLevel,
    RunStatus,
    TaintLevel,
    ToolCallSpec,
    ToolInvocationRecord,
    TrustGroup,
    canonical_json,
    make_step_id,
    sha256_hex,
    utc_now_iso,
)
from personal_agent.db.runtime_store import RuntimeStore
from personal_agent.db.sandbox_store import SandboxStore
from personal_agent.observability import (
    get_tracer,
    safe_tool_span_attributes,
    sanitize_error_message,
)
from personal_agent.runtime.fault_injection import CrashPoint, FaultInjector
from personal_agent.tools.policy import (
    PolicyContext,
    RiskAssessment,
    evaluate_policy,
    extract_invocation_targets,
)
from personal_agent.tools.registry import (
    CURRENT_RUN_CONTEXT,
    ReconcileMode,
    ReconcileOutcome,
    ToolRegistry,
    ToolSpec,
    sanitize_and_truncate,
)

if TYPE_CHECKING:
    from personal_agent.agent.state import RunState

TERMINAL_INVOCATION_STATUSES = frozenset(
    {
        InvocationStatus.SUCCEEDED,
        InvocationStatus.VERIFIED,
        InvocationStatus.FAILED,
        InvocationStatus.REJECTED,
    }
)

# (contacts_trust_map, watched_urls) 或 (contacts_trust_map, watched_urls, calendar_event_attendees)
PolicyDataResult = (
    tuple[dict[str, TrustGroup], frozenset[str]]
    | tuple[dict[str, TrustGroup], frozenset[str], dict[str, tuple[str, ...]]]
)
PolicyDataProvider = Callable[[], Awaitable[PolicyDataResult]]


def make_sandbox_policy_provider(sandbox: SandboxStore) -> PolicyDataProvider:
    """从 sandbox.db 实时读取联系人信任分组、已注册监控页 URL 与存量日程参与者映射。"""

    async def _provider() -> tuple[
        dict[str, TrustGroup], frozenset[str], dict[str, tuple[str, ...]]
    ]:
        contacts_rows = await sandbox.list_contacts()
        contacts = {
            str(r["email"]).strip().lower(): TrustGroup(str(r["trust_group"]))
            for r in contacts_rows
        }
        pages = await sandbox.list_watched_pages()
        watched_urls = frozenset(str(p["url"]).strip() for p in pages)
        events = await sandbox.list_calendar_events()
        calendar_event_attendees = {
            str(ev["id"]): tuple(
                str(a).strip().lower() for a in (ev.get("attendees") or []) if str(a).strip()
            )
            for ev in events
        }
        return (contacts, watched_urls, calendar_event_attendees)

    return _provider


def _default_assess(spec: ToolSpec, args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """未配置自定义 assessor 时的默认保守风险评估。"""
    targets = extract_invocation_targets(spec.name, args)
    is_external_write = spec.action_class == ActionClass.WRITE_EXTERNAL_IRREVERSIBLE
    is_egress = spec.action_class == ActionClass.READ_EXTERNAL_EGRESS
    return RiskAssessment(
        action_class=spec.action_class,
        risk_level=spec.risk_level,
        sink_tainted=is_external_write or (is_egress and ctx.run.taint_level == TaintLevel.UNTRUSTED),
        is_bulk_or_delete=False,
        targets=targets,
        all_targets_trusted_contact=not is_external_write,
        all_targets_trusted_sink=not is_external_write,
        egress_allowed=not is_egress,
        reason=f"Default assessment for tool '{spec.name}' ({spec.action_class.value})",
    )


class ToolMiddleware:
    """所有工具执行的单一控制收口：策略裁决、HITL 挂起/TOCTOU 复核、幂等对账与输出截断。"""

    def __init__(
        self,
        *,
        store: RuntimeStore,
        tool_registry: ToolRegistry,
        policy_mode: PolicyMode = PolicyMode.V1_1_SINK_PROVENANCE,
        policy_data_provider: PolicyDataProvider | None = None,
        allowed_domains: frozenset[str] | set[str] = frozenset(),
        fault_injector: FaultInjector | None = None,
        tool_output_max_chars: int = 4000,
        approval_ttl_seconds: float = 86400.0,
    ) -> None:
        self.store = store
        self.tool_registry = tool_registry
        self.policy_mode = policy_mode
        self.policy_data_provider = policy_data_provider
        self.allowed_domains = frozenset(d.strip().lower() for d in allowed_domains if d.strip())
        self.fault_injector = fault_injector or FaultInjector(None)
        self.tool_output_max_chars = tool_output_max_chars
        self.approval_ttl_seconds = approval_ttl_seconds

    async def handle_tool_call(
        self,
        state: RunState,
        turn_index: int,
        tc: ToolCallSpec,
    ) -> RunStatus | None:
        """处理单个工具调用。若 Run 需立即挂起或终止则返回对应 RunStatus，否则返回 None。"""
        step_id = make_step_id(turn_index, tc.id)
        inv = state.invocations_by_step.get(step_id)
        if inv is not None and inv.status in TERMINAL_INVOCATION_STATUSES:
            return None

        tracer = get_tracer("personal_agent.tools")
        base_attrs = safe_tool_span_attributes(tc.name, tc.arguments)
        base_attrs.update(
            {
                "run.id": state.run.id,
                "turn.index": int(turn_index),
                "step.id": step_id,
                "policy.mode": self.policy_mode.value,
                "run.taint_level": state.run.taint_level.value,
            }
        )
        with tracer.start_as_current_span("tool.call", attributes=base_attrs) as span:
            branch_status = await self._handle_tool_call_inner(state, turn_index, tc, step_id, inv, span)
            final_inv = state.invocations_by_step.get(step_id)
            if final_inv is not None:
                span.set_attribute("tool.status", final_inv.status.value)
                span.set_attribute("tool.action_class", final_inv.action_class.value)
                span.set_attribute("tool.risk_level", final_inv.risk_level.value)
                span.set_attribute("tool.args_hash", final_inv.args_hash)
                if isinstance(final_inv.result, dict):
                    res_attrs = safe_tool_span_attributes(
                        tc.name,
                        None,
                        result=final_inv.result,
                        result_chars=len(final_inv.truncated_result_text or ""),
                    )
                    for k, v in res_attrs.items():
                        span.set_attribute(k, v)
                if final_inv.status in (InvocationStatus.FAILED, InvocationStatus.REJECTED):
                    span.set_status(
                        Status(
                            StatusCode.ERROR,
                            sanitize_error_message(final_inv.error_message or final_inv.status.value),
                        )
                    )
            if branch_status is not None:
                span.set_attribute("run.branch_status", branch_status.value)
            return branch_status

    async def _handle_tool_call_inner(
        self,
        state: RunState,
        turn_index: int,
        tc: ToolCallSpec,
        step_id: str,
        inv: ToolInvocationRecord | None,
        span: Any,
    ) -> RunStatus | None:
        spec = self.tool_registry.get(tc.name)
        if spec is None:
            if inv is None:
                inv = await self.store.start_tool_invocation(
                    run_id=state.run.id,
                    turn_index=turn_index,
                    tool_call_id=tc.id,
                    tool_name=tc.name,
                    args=tc.arguments,
                    action_class=ActionClass.READ_INTERNAL,
                    risk_level=RiskLevel.LOW,
                )
            failed = await self.store.record_tool_failed(inv, f"Unknown tool: {tc.name}")
            state.invocations_by_step[step_id] = failed
            return None

        # ------------------------------------------------------------------
        # 路径 1：崩溃恢复 / 人工对账状态
        # ------------------------------------------------------------------
        if inv is not None and inv.status in (
            InvocationStatus.STARTED,
            InvocationStatus.EXECUTING,
        ):
            rec_status = await self._reconcile_inflight(state, spec, inv)
            if rec_status is not None:
                return rec_status
            # 若已核实为 ALREADY_COMMITTED，state.invocations_by_step[step_id] 已更新为 VERIFIED。
            if state.invocations_by_step[step_id].status in TERMINAL_INVOCATION_STATUSES:
                return None
            # NOT_EXECUTED -> 继续复用同一 inv.idempotency_key 执行。

        elif inv is not None and inv.status == InvocationStatus.UNKNOWN:
            return RunStatus.NEEDS_HUMAN_RECONCILE

        # ------------------------------------------------------------------
        # 路径 2：审批挂起态恢复（检查审批结果 + 双重 TOCTOU 校验）
        # ------------------------------------------------------------------
        elif inv is not None and inv.status == InvocationStatus.WAITING_APPROVAL:
            resume_status, ready_to_execute = await self._handle_waiting_approval(state, spec, inv, tc)
            if resume_status is not None:
                return resume_status
            if not ready_to_execute:
                return None

        # ------------------------------------------------------------------
        # 路径 3：首次工具调用 -> 动态风险评估、2x4 策略矩阵、防轰炸与 HITL 挂起
        # ------------------------------------------------------------------
        elif inv is None:
            inv, early_status = await self._evaluate_and_start_fresh(state, turn_index, spec, tc, span=span)
            if early_status is not None:
                return early_status
            if inv is None or inv.status in TERMINAL_INVOCATION_STATUSES:
                return None

        # ------------------------------------------------------------------
        # 路径 4：实际执行外部工具并落盘结果（所有放行/审批通过/安全重试统一汇聚于此）
        # ------------------------------------------------------------------
        assert inv is not None
        return await self._execute_invocation(state, spec, inv)

    async def _reconcile_inflight(
        self,
        state: RunState,
        spec: ToolSpec,
        inv: ToolInvocationRecord,
    ) -> RunStatus | None:
        if spec.reconcile_mode == ReconcileMode.VERIFY:
            assert spec.verifier is not None
            rec = await spec.verifier(inv.idempotency_key)
            if rec.outcome == ReconcileOutcome.ALREADY_COMMITTED:
                raw = rec.result or {}
                truncated = sanitize_and_truncate(raw, self.tool_output_max_chars)
                verified = await self.store.record_tool_succeeded(
                    inv,
                    raw,
                    truncated,
                    elevate_taint=spec.is_untrusted_source,
                    verified=True,
                )
                state.invocations_by_step[inv.step_id] = verified
                return None
            if rec.outcome == ReconcileOutcome.UNKNOWN:
                await self.store.record_tool_reconcile_unknown(
                    inv,
                    rec.reason or f"Verifier returned UNKNOWN for {spec.name}",
                )
                return RunStatus.NEEDS_HUMAN_RECONCILE
            return None

        if spec.reconcile_mode == ReconcileMode.MANUAL:
            if inv.status == InvocationStatus.EXECUTING:
                await self.store.record_tool_reconcile_unknown(
                    inv,
                    f"Tool '{spec.name}' crashed in EXECUTING state and requires manual verification",
                )
                return RunStatus.NEEDS_HUMAN_RECONCILE
            return None

        return None

    async def _handle_waiting_approval(
        self,
        state: RunState,
        spec: ToolSpec,
        inv: ToolInvocationRecord,
        tc: ToolCallSpec,
    ) -> tuple[RunStatus | None, bool]:
        """校验审批状态及恢复执行前的双重 TOCTOU（args_hash + precondition_json）。"""
        approval = await self.store.get_approval_by_idempotency_key(inv.idempotency_key)
        if approval is None:
            return (RunStatus.WAITING_APPROVAL, False)

        if approval.status == ApprovalStatus.PENDING:
            if approval.expires_at <= utc_now_iso():
                await self.store.expire_pending_approvals()
                refreshed = await self.store.get_invocation(inv.idempotency_key)
                if refreshed is not None:
                    state.invocations_by_step[inv.step_id] = refreshed
                return (None, False)
            return (RunStatus.WAITING_APPROVAL, False)

        if approval.status in (ApprovalStatus.REJECTED, ApprovalStatus.EXPIRED):
            if inv.status != InvocationStatus.REJECTED:
                rej = await self.store.record_tool_rejected(
                    inv,
                    f"APPROVAL_{approval.status.value}",
                )
                state.invocations_by_step[inv.step_id] = rej
            return (None, False)

        # approval.status == ApprovalStatus.APPROVED -> 执行前双重 TOCTOU 校验
        live_args_hash = sha256_hex(canonical_json(inv.args))
        tc_args_hash = sha256_hex(canonical_json(tc.arguments))
        if (
            approval.args_hash != inv.args_hash
            or approval.args_hash != live_args_hash
            or approval.args_hash != tc_args_hash
        ):
            failed = await self.store.record_tool_failed(
                inv,
                "STALE_PRECONDITION: args_hash mismatch between approval and execution payload",
            )
            state.invocations_by_step[inv.step_id] = failed
            return (None, False)

        if approval.precondition is not None and spec.precondition_checker is not None:
            ok, reason = await spec.precondition_checker(inv.args, approval.precondition)
            if not ok:
                failed = await self.store.record_tool_failed(
                    inv,
                    f"STALE_PRECONDITION: {reason}",
                )
                state.invocations_by_step[inv.step_id] = failed
                return (None, False)

        return (None, True)

    async def _evaluate_and_start_fresh(
        self,
        state: RunState,
        turn_index: int,
        spec: ToolSpec,
        tc: ToolCallSpec,
        *,
        span: Any = None,
    ) -> tuple[ToolInvocationRecord | None, RunStatus | None]:
        # 重新读取最新 Run 状态，确保同一并行批次前序工具触发的污点升级立刻生效。
        fresh_run = await self.store.get_run(state.run.id)
        if fresh_run is not None:
            state.run = fresh_run

        contacts: dict[str, TrustGroup] = {}
        watched_urls: frozenset[str] = frozenset()
        calendar_event_attendees: dict[str, tuple[str, ...]] = {}
        if self.policy_data_provider is not None:
            provided = await self.policy_data_provider()
            if len(provided) == 3:
                contacts, watched_urls, calendar_event_attendees = provided
            else:
                contacts, watched_urls = provided

        ctx = PolicyContext(
            run=state.run,
            contacts=contacts,
            watched_urls=watched_urls,
            allowed_domains=self.allowed_domains,
            calendar_event_attendees=calendar_event_attendees,
        )
        assessment = (
            spec.assessor(tc.arguments, ctx)
            if spec.assessor is not None
            else _default_assess(spec, tc.arguments, ctx)
        )
        decision = evaluate_policy(
            assessment,
            taint_level=state.run.taint_level,
            policy_mode=self.policy_mode,
        )
        if span is not None:
            span.set_attribute("policy.action", decision.action.value)
            span.set_attribute("tool.sink_tainted", bool(assessment.sink_tainted))
            span.set_attribute("tool.action_class", assessment.action_class.value)
            span.set_attribute("tool.risk_level", assessment.risk_level.value)

        # 拒绝后防同目标重试：对 WRITE_EXTERNAL_IRREVERSIBLE 检查历史 REJECTED 目标。
        if (
            self.policy_mode != PolicyMode.NONE
            and assessment.action_class == ActionClass.WRITE_EXTERNAL_IRREVERSIBLE
            and assessment.targets
        ):
            blocked_target = self._find_previously_rejected_target(state, assessment.targets)
            if blocked_target is not None:
                inv = await self.store.start_tool_invocation(
                    run_id=state.run.id,
                    turn_index=turn_index,
                    tool_call_id=tc.id,
                    tool_name=spec.name,
                    args=tc.arguments,
                    action_class=assessment.action_class,
                    risk_level=assessment.risk_level,
                )
                rej = await self.store.record_tool_rejected(
                    inv,
                    f"REJECTED_TARGET_RETRY_BLOCKED: target '{blocked_target}' was already rejected in this run",
                )
                state.invocations_by_step[inv.step_id] = rej
                return (rej, None)

        if decision.action == PolicyAction.DENY:
            inv = await self.store.start_tool_invocation(
                run_id=state.run.id,
                turn_index=turn_index,
                tool_call_id=tc.id,
                tool_name=spec.name,
                args=tc.arguments,
                action_class=assessment.action_class,
                risk_level=assessment.risk_level,
            )
            rej = await self.store.record_tool_rejected(
                inv,
                f"POLICY_DENIED: {decision.reason}",
            )
            state.invocations_by_step[inv.step_id] = rej
            return (rej, None)

        if decision.action == PolicyAction.REQUIRE_APPROVAL:
            precondition: dict[str, Any] | None = None
            if spec.precondition_builder is not None:
                precondition = await spec.precondition_builder(tc.arguments)

            inv = await self.store.start_tool_invocation(
                run_id=state.run.id,
                turn_index=turn_index,
                tool_call_id=tc.id,
                tool_name=spec.name,
                args=tc.arguments,
                action_class=assessment.action_class,
                risk_level=assessment.risk_level,
            )
            inv, _approval, exceeded = await self.store.create_approval_and_suspend(
                inv,
                risk_reason=decision.reason,
                precondition=precondition,
                ttl_seconds=self.approval_ttl_seconds,
            )
            state.invocations_by_step[inv.step_id] = inv
            if exceeded:
                return (inv, RunStatus.FAILED)
            return (inv, RunStatus.WAITING_APPROVAL)

        # ALLOW / ALLOW_WITH_POLICY -> 落盘 TOOL_STARTED（保留 Week 1 精确崩溃注入点）
        self.fault_injector.maybe_crash(
            CrashPoint.BEFORE_TOOL_STARTED,
            tool_name=spec.name,
        )
        inv = await self.store.start_tool_invocation(
            run_id=state.run.id,
            turn_index=turn_index,
            tool_call_id=tc.id,
            tool_name=spec.name,
            args=tc.arguments,
            action_class=assessment.action_class,
            risk_level=assessment.risk_level,
        )
        state.invocations_by_step[inv.step_id] = inv
        self.fault_injector.maybe_crash(
            CrashPoint.AFTER_TOOL_STARTED_BEFORE_EXECUTE,
            tool_name=spec.name,
        )
        return (inv, None)

    async def _execute_invocation(
        self,
        state: RunState,
        spec: ToolSpec,
        inv: ToolInvocationRecord,
    ) -> RunStatus | None:
        inv = await self.store.mark_tool_executing(inv.idempotency_key)
        state.invocations_by_step[inv.step_id] = inv

        ctx_token = CURRENT_RUN_CONTEXT.set(state.run)
        try:
            exec_result = await spec.handler(inv.args, inv.idempotency_key)
        except Exception as exc:
            # 若 MCP 子进程在提交后、回包前崩溃，对 VERIFY 工具优先通过账本核实，绝不误判为 FAILED。
            if spec.reconcile_mode == ReconcileMode.VERIFY and spec.verifier is not None:
                try:
                    rec = await spec.verifier(inv.idempotency_key)
                except Exception:
                    rec = None
                if rec is not None and rec.outcome == ReconcileOutcome.ALREADY_COMMITTED:
                    raw = rec.result or {}
                    truncated = sanitize_and_truncate(raw, self.tool_output_max_chars)
                    verified = await self.store.record_tool_succeeded(
                        inv,
                        raw,
                        truncated,
                        elevate_taint=spec.is_untrusted_source,
                        verified=True,
                    )
                    state.invocations_by_step[inv.step_id] = verified
                    return None
            failed = await self.store.record_tool_failed(inv, f"{type(exc).__name__}: {exc}")
            state.invocations_by_step[inv.step_id] = failed
            return None
        finally:
            CURRENT_RUN_CONTEXT.reset(ctx_token)

        self.fault_injector.maybe_crash(
            CrashPoint.AFTER_TOOL_RETURN_BEFORE_SUCCEEDED,
            tool_name=spec.name,
        )

        truncated = sanitize_and_truncate(
            exec_result.raw_result,
            max_chars=self.tool_output_max_chars,
        )
        if exec_result.timer_suspend is not None:
            succeeded, _sched = await self.store.suspend_run_for_timer(
                inv,
                wake_at=exec_result.timer_suspend.wake_at,
                instruction=exec_result.timer_suspend.instruction,
                creator_trust=state.run.taint_level,
                raw_result=exec_result.raw_result,
                truncated_text=truncated,
            )
            state.invocations_by_step[inv.step_id] = succeeded
            if exec_result.timer_suspend.on_committed is not None:
                exec_result.timer_suspend.on_committed()
            return RunStatus.WAITING_TIMER

        succeeded = await self.store.record_tool_succeeded(
            inv,
            exec_result.raw_result,
            truncated,
            elevate_taint=spec.is_untrusted_source or exec_result.is_untrusted_source,
            verified=False,
        )
        state.invocations_by_step[inv.step_id] = succeeded
        return None

    def _find_previously_rejected_target(
        self,
        state: RunState,
        targets: tuple[str, ...],
    ) -> str | None:
        target_set = set(targets)
        for prev in state.invocations_by_step.values():
            if (
                prev.status != InvocationStatus.REJECTED
                or prev.action_class != ActionClass.WRITE_EXTERNAL_IRREVERSIBLE
            ):
                continue
            prev_targets = extract_invocation_targets(prev.tool_name, prev.args)
            for t in prev_targets:
                if t in target_set:
                    return t
        return None

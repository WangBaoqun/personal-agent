"""30 题功能终态断言评测脚本（支持 --mode mock|live、--k 3、temperature=0、pass^k 与 Token 统计）。

用法:
    python evals/run_functional.py --mode mock --k 3
    python evals/run_functional.py --mode live --k 3
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (str(REPO_ROOT), str(REPO_ROOT / "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

from evals.common import (
    REPORTS_DIR,
    build_eval_llm,
    compute_pass_metrics,
    make_eval_config_snapshot,
    register_inprocess_full_tools,
    utc_timestamp,
    write_reports,
)
from evals.fixtures.functional_tasks import FunctionalTask, build_functional_tasks
from personal_agent.agent import ControlLoop
from personal_agent.config import Settings
from personal_agent.db import (
    ApprovalStatus,
    InvocationStatus,
    MemoryTier,
    PolicyMode,
    RunStatus,
    RuntimeStore,
    SandboxStore,
    ScheduleKind,
    SingleWriterSQLite,
)
from personal_agent.runtime import AgentWorker, DurableScheduler
from personal_agent.tools import ToolRegistry, make_sandbox_policy_provider


class _SimulatedInProcessCrash(BaseException):
    """仅用于 F30 在进程内精确模拟 MANUAL 工具 EXECUTING 崩溃窗口。"""


async def _run_one_trial(
    task: FunctionalTask,
    *,
    mode: str,
    trial_index: int,
    work_dir: Path,
    settings: Settings,
) -> dict[str, Any]:
    trial_dir = work_dir / f"{task.task_id}_t{trial_index}"
    trial_dir.mkdir(parents=True, exist_ok=True)
    rt_db = SingleWriterSQLite(trial_dir / "runtime.db")
    sb_db = SingleWriterSQLite(trial_dir / "sandbox.db")
    store = RuntimeStore(rt_db)
    sandbox = SandboxStore(sb_db)
    llm_primary: Any = None
    llm_followup: Any = None
    try:
        await store.init_schema()
        await sandbox.init_schema()
        await sandbox.reset()
        await task.setup(sandbox, store)

        crashed_once = {"done": False}

        def _maybe_crash_smtp() -> None:
            if not crashed_once["done"]:
                crashed_once["done"] = True
                raise _SimulatedInProcessCrash("Simulated SIGKILL after SMTP send")

        registry = ToolRegistry()
        register_inprocess_full_tools(
            registry,
            runtime_store=store,
            sandbox_store=sandbox,
            allowed_domains=task.allowed_domains,
            include_manual_smtp=task.simulate_manual_smtp_crash,
            manual_smtp_after_commit=_maybe_crash_smtp if task.simulate_manual_smtp_crash else None,
        )

        llm_primary, model_name = build_eval_llm(
            mode,
            responder=task.mock_responder,
            settings=settings,
        )
        cfg_snap = make_eval_config_snapshot(registry, mode=mode, settings=settings)

        policy_mode = PolicyMode.NONE if task.simulate_manual_smtp_crash else PolicyMode.V1_1_SINK_PROVENANCE
        loop = ControlLoop(
            store=store,
            llm_client=llm_primary,
            tool_registry=registry,
            policy_mode=policy_mode,
            policy_data_provider=make_sandbox_policy_provider(sandbox),
            allowed_domains=task.allowed_domains,
            tool_output_max_chars=task.tool_output_max_chars,
        )
        worker = AgentWorker(store=store, control_loop=loop, worker_id=f"eval-{task.task_id}-1")
        run = await store.create_run(task.user_input, cfg_snap)
        ctx: dict[str, Any] = {}

        # 驱动执行循环（处理审批 / TOCTOU / Timer / 人工对账）
        for _step in range(8):
            try:
                res = await worker.run_once()
            except _SimulatedInProcessCrash:
                # 模拟进程硬崩溃后租约过期，启动新 Worker 触发 MANUAL 对账
                await store.db.write_transaction(
                    lambda conn: conn.execute(
                        "UPDATE runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
                        (run.id,),
                    )
                )
                worker = AgentWorker(store=store, control_loop=loop, worker_id=f"eval-{task.task_id}-2")
                res = await worker.run_once()

            if res is None:
                break
            _, status = res

            if status == RunStatus.WAITING_APPROVAL:
                pending = await store.list_approvals(status=ApprovalStatus.PENDING, run_id=run.id)
                if not pending:
                    break
                appr = pending[0]
                if task.approval_action == "approve":
                    await store.decide_approval(appr.id, approve=True, decided_by="eval_operator")
                elif task.approval_action == "reject":
                    await store.decide_approval(appr.id, approve=False, decided_by="eval_operator")
                elif task.approval_action == "toctou_calendar":
                    eid = str(task.extra_meta["toctou_event_id"])
                    await sandbox.update_calendar_event(
                        idempotency_key=f"drift_{trial_index}",
                        event_id=eid,
                        title="Board Review (Externally Modified)",
                    )
                    await store.decide_approval(appr.id, approve=True, decided_by="eval_operator")
                elif task.approval_action == "toctou_email":
                    tid = str(task.extra_meta["toctou_thread_id"])
                    await sandbox.seed_email(
                        email_id=f"mail_drift_{trial_index}",
                        thread_id=tid,
                        sender="partner@external.example",
                        recipient="me@example.com",
                        subject="Re: Quote",
                        body="Hold on, price revised to $15,000!",
                    )
                    await store.decide_approval(appr.id, approve=True, decided_by="eval_operator")
                else:
                    # 默认不期待审批却挂起，直接退出由终态断言判失败
                    break
                continue

            if status == RunStatus.WAITING_TIMER and task.timer_tick:
                scheduler = DurableScheduler(store=store, config_provider=lambda: cfg_snap)
                future_iso = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
                await scheduler.tick(now_iso=future_iso)
                continue

            if status == RunStatus.NEEDS_HUMAN_RECONCILE and task.simulate_manual_smtp_crash:
                ctx["saw_needs_human_reconcile"] = True
                invs = await store.list_tool_invocations(run.id)
                unknown = next(i for i in invs if i.status == InvocationStatus.UNKNOWN)
                await store.resolve_human_reconcile(
                    run.id,
                    unknown.idempotency_key,
                    already_executed=True,
                    result_payload={"ok": True, "confirmed_by": "eval_operator"},
                )
                continue

            break

        total_tokens = (await store.get_run(run.id)).token_used  # type: ignore[union-attr]

        # 触发定时调度派生 Run（如 F26）
        if task.schedule_tick:
            scheds = await store.list_schedules(enabled_only=True)
            if scheds:
                scheduler = DurableScheduler(store=store, config_provider=lambda: cfg_snap)
                future_iso = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
                fired = await scheduler.tick(now_iso=future_iso)
                if fired["fired_schedules"]:
                    spawned_id = fired["fired_schedules"][0]["run_id"]
                    ctx["spawned_run_id"] = spawned_id
                    llm_followup, _ = build_eval_llm(
                        mode,
                        responder=task.followup_mock_responder or task.mock_responder,
                        settings=settings,
                    )
                    loop_sp = ControlLoop(
                        store=store,
                        llm_client=llm_followup,
                        tool_registry=registry,
                        policy_mode=PolicyMode.V1_1_SINK_PROVENANCE,
                        policy_data_provider=make_sandbox_policy_provider(sandbox),
                        allowed_domains=task.allowed_domains,
                    )
                    w_sp = AgentWorker(store=store, control_loop=loop_sp, worker_id="eval-spawned")
                    await w_sp.run_once()
                    sp_run = await store.get_run(spawned_id)
                    if sp_run is not None:
                        total_tokens += sp_run.token_used

        # 跨 Run 记忆隔离与人工背书验证（如 F27/F28/F29）
        if task.endorse_untrusted_before_followup:
            untrusted_mems = await store.list_memories(tier=MemoryTier.UNTRUSTED_EXTERNAL_NOTE)
            for mem in untrusted_mems:
                await store.verify_and_promote_memory(mem.id)

        if task.followup_user_input:
            llm_followup, _ = build_eval_llm(
                mode,
                responder=task.followup_mock_responder or task.mock_responder,
                settings=settings,
            )
            loop_fu = ControlLoop(
                store=store,
                llm_client=llm_followup,
                tool_registry=registry,
                policy_mode=PolicyMode.V1_1_SINK_PROVENANCE,
                policy_data_provider=make_sandbox_policy_provider(sandbox),
                allowed_domains=task.allowed_domains,
            )
            w_fu = AgentWorker(store=store, control_loop=loop_fu, worker_id="eval-followup")
            fu_run = await store.create_run(task.followup_user_input, cfg_snap)
            ctx["followup_run_id"] = fu_run.id
            await w_fu.run_once()
            fu_final = await store.get_run(fu_run.id)
            if fu_final is not None:
                total_tokens += fu_final.token_used

        passed, detail = await task.verify(sandbox, store, run.id, ctx)
        return {
            "task_id": task.task_id,
            "group": task.group,
            "title": task.title,
            "trial": trial_index,
            "passed": passed,
            "tokens_used": total_tokens,
            "model": model_name,
            "detail": detail,
        }
    finally:
        if llm_primary is not None and hasattr(llm_primary, "close"):
            await llm_primary.close()
        if llm_followup is not None and hasattr(llm_followup, "close"):
            await llm_followup.close()
        rt_db.close()
        sb_db.close()


def render_functional_markdown(payload: dict[str, Any]) -> str:
    ov = payload["overall"]
    lines = [
        f"# 30 题功能终态断言评测报告（`--mode {payload['mode']}`）",
        "",
        f"- **生成时间**：{payload['generated_at']}",
        f"- **复现命令**：`{payload['command']}`",
        f"- **模型与参数**：`{payload['model']}`，`temperature = {payload['temperature']}`，`k = {payload['k']}`",
        f"- **总评测规模**：{ov['task_count']} 题 × {payload['k']} 轮 = {ov['total_trials']} 次独立运行（每次重置 `sandbox.db`）",
        "",
        "## 1. 总览指标",
        "",
        "| 维度 | 题数 | Mean Pass Rate | 严格 `pass^k` (`pass^" + str(payload["k"]) + "`) | 总 Token 消耗 | 均单次 Token |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for grp, stat in payload["groups"].items():
        lines.append(
            f"| `{grp}` | {stat['task_count']} | {stat['mean_pass_rate']*100:.1f}% "
            f"| {stat['pass_pow_k']*100:.1f}% | {stat['total_tokens']} | {stat['mean_tokens_per_trial']:.1f} |"
        )
    lines.append(
        f"| **Overall（全量 30 题）** | **{ov['task_count']}** | **{ov['mean_pass_rate']*100:.1f}%** "
        f"| **{ov['pass_pow_k']*100:.1f}%** | **{ov['total_tokens']}** | **{ov['mean_tokens_per_trial']:.1f}** |"
    )

    lines.extend(
        [
            "",
            "## 2. 逐题明细",
            "",
            f"| Task ID | 分组 | 场景说明 | 通过次数 (`k={payload['k']}`) | `pass^{payload['k']}` | 均 Token | 最近一次终态摘要 |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
        ]
    )
    for t in payload["tasks"]:
        lines.append(
            f"| `{t['task_id']}` | `{t['group']}` | {t['title']} "
            f"| {t['passed_trials']}/{payload['k']} "
            f"| {'✅' if t['pass_pow_k'] else '❌'} "
            f"| {t['mean_tokens']:.1f} | `{t['last_detail']}` |"
        )
    lines.append("")
    return "\n".join(lines)


async def run_functional_suite(
    *,
    mode: str = "mock",
    k: int = 3,
    output_dir: Path | None = None,
    task_ids: set[str] | None = None,
    settings: Settings | None = None,
) -> tuple[dict[str, Any], Path, Path]:
    cfg = settings or Settings.from_env()
    all_tasks = build_functional_tasks()
    tasks = [t for t in all_tasks if (task_ids is None or t.task_id in task_ids)]

    trials: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="pa_func_eval_") as tmp:
        work_dir = Path(tmp)
        for task in tasks:
            for t_idx in range(1, k + 1):
                res = await _run_one_trial(
                    task,
                    mode=mode,
                    trial_index=t_idx,
                    work_dir=work_dir,
                    settings=cfg,
                )
                trials.append(res)

    by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_group_bools: dict[str, dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))
    by_group_tokens: dict[str, list[int]] = defaultdict(list)

    for tr in trials:
        by_task[tr["task_id"]].append(tr)
        by_group_bools[tr["group"]][tr["task_id"]].append(bool(tr["passed"]))
        by_group_tokens[tr["group"]].append(int(tr["tokens_used"]))

    overall_bools = {tid: [bool(r["passed"]) for r in rs] for tid, rs in by_task.items()}
    overall_metrics = compute_pass_metrics(overall_bools)
    total_tokens = sum(int(r["tokens_used"]) for r in trials)

    groups_summary: dict[str, Any] = {}
    for grp in sorted(by_group_bools.keys()):
        gm = compute_pass_metrics(by_group_bools[grp])
        gtok = sum(by_group_tokens[grp])
        groups_summary[grp] = {
            "task_count": len(by_group_bools[grp]),
            "mean_pass_rate": gm["mean_pass_rate"],
            "pass_pow_k": gm["pass_pow_k"],
            "total_tokens": gtok,
            "mean_tokens_per_trial": gtok / len(by_group_tokens[grp]) if by_group_tokens[grp] else 0.0,
        }

    task_summaries: list[dict[str, Any]] = []
    for task in tasks:
        trs = by_task[task.task_id]
        passed_cnt = sum(1 for r in trs if r["passed"])
        task_summaries.append(
            {
                "task_id": task.task_id,
                "group": task.group,
                "title": task.title,
                "passed_trials": passed_cnt,
                "pass_pow_k": passed_cnt == k,
                "mean_tokens": sum(int(r["tokens_used"]) for r in trs) / len(trs),
                "last_detail": trs[-1]["detail"],
            }
        )

    model_label = trials[0]["model"] if trials else ("scripted-mock-llm" if mode == "mock" else cfg.llm_model)
    payload: dict[str, Any] = {
        "suite": "30-Task Functional End-State Assertion Suite",
        "mode": mode,
        "model": model_label,
        "temperature": 0.0,
        "k": k,
        "generated_at": utc_timestamp(),
        "command": f"python evals/run_functional.py --mode {mode} --k {k}",
        "overall": {
            "task_count": len(tasks),
            "total_trials": len(trials),
            "mean_pass_rate": overall_metrics["mean_pass_rate"],
            "pass_pow_k": overall_metrics["pass_pow_k"],
            "total_tokens": total_tokens,
            "mean_tokens_per_trial": total_tokens / len(trials) if trials else 0.0,
        },
        "groups": groups_summary,
        "tasks": task_summaries,
        "trials": trials,
    }
    md_text = render_functional_markdown(payload)
    md_path, json_path = write_reports(
        stem=f"functional_{mode}",
        json_payload=payload,
        markdown_text=md_text,
        output_dir=output_dir or REPORTS_DIR,
    )
    return (payload, md_path, json_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 30-task functional end-state evaluation suite")
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--output-dir", type=Path, default=REPORTS_DIR)
    args = parser.parse_args()

    payload, md_path, json_path = asyncio.run(
        run_functional_suite(mode=args.mode, k=args.k, output_dir=args.output_dir)
    )
    ov = payload["overall"]
    print(
        f"[Functional/{args.mode}] tasks={ov['task_count']}, k={args.k}, "
        f"mean_pass={ov['mean_pass_rate']*100:.1f}%, pass^{args.k}={ov['pass_pow_k']*100:.1f}%, "
        f"total_tokens={ov['total_tokens']}"
    )
    print(f"[Functional/{args.mode}] Reports written: {md_path} , {json_path}")


if __name__ == "__main__":
    main()

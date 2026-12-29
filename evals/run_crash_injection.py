"""实验 A：4 断点真实进程强杀（os._exit(137)）崩溃恢复消融实验。

用法:
    python evals/run_crash_injection.py
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import psutil

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evals.common import REPORTS_DIR, subprocess_env_with_src, utc_timestamp, write_reports
from evals.crash_eval_worker import TURN0_TOKENS, TURN1_TOKENS
from personal_agent.db import (
    ConfigSnapshot,
    InvocationStatus,
    RunStatus,
    RuntimeStore,
    SandboxStore,
    SingleWriterSQLite,
)
from personal_agent.runtime import CrashPoint

WORKER_SCRIPT = REPO_ROOT / "evals" / "crash_eval_worker.py"
EXPECTED_CLEAN_TOKENS = TURN0_TOKENS + TURN1_TOKENS

SCENARIOS: list[tuple[str, str, str, bool]] = [
    ("insert_email", "INSERT", "send_email", False),
    ("update_calendar", "UPDATE", "update_calendar_event", True),
    ("delete_calendar", "DELETE", "delete_calendar_event", True),
]

CRASH_POINTS: list[CrashPoint] = [
    CrashPoint.BEFORE_TOOL_STARTED,
    CrashPoint.AFTER_TOOL_STARTED_BEFORE_EXECUTE,
    CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN,
    CrashPoint.AFTER_TOOL_RETURN_BEFORE_SUCCEEDED,
]


@dataclass(slots=True)
class CrashCaseResult:
    arm: str
    scenario: str
    op_kind: str
    crash_point: str
    completed: bool
    duplicate_side_effect: bool
    side_effect_detail: str
    total_tokens_spent: int
    wasted_tokens: int
    orphan_mcp_pids: int
    db_integrity_ok: bool


def _wait_pids_gone(pids: list[int], timeout: float = 4.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = [pid for pid in pids if psutil.pid_exists(pid)]
        if not alive:
            return []
        time.sleep(0.05)
    return [pid for pid in pids if psutil.pid_exists(pid)]


def _spawn_crash_worker(
    *,
    arm: str,
    runtime_db: Path,
    sandbox_db: Path,
    scenario: str,
    worker_id: str,
    pid_file: Path,
    token_log: Path,
    crash_point: CrashPoint | None = None,
    crash_tool: str | None = None,
    lease_ttl: float = 0.25,
) -> subprocess.CompletedProcess[str]:
    env = subprocess_env_with_src()
    env.pop("PA_CRASH_POINT", None)
    env.pop("PA_CRASH_TOOL", None)
    if crash_point is not None:
        env["PA_CRASH_POINT"] = crash_point.value
    if crash_tool is not None:
        env["PA_CRASH_TOOL"] = crash_tool

    return subprocess.run(
        [
            sys.executable,
            str(WORKER_SCRIPT),
            "--arm",
            arm,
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
            "--mcp-pid-file",
            str(pid_file),
            "--token-log",
            str(token_log),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )


def _read_logged_tokens(token_log: Path) -> int:
    if not token_log.exists():
        return 0
    return sum(int(line.strip()) for line in token_log.read_text(encoding="utf-8").splitlines() if line.strip())


async def _init_case_dbs(
    runtime_db: Path, sandbox_db: Path, scenario: str, seed_event: bool
) -> str:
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
            base_url="mock://crash-ablation",
            model="scripted-crash-llm",
            temperature=0.0,
            prompt_version="v1.1",
            tool_schema_hash="crash-eval",
        )
        run = await store.create_run(f"Crash eval {scenario}", cfg)
        return run.id
    finally:
        rt_db.close()
        sb_db.close()


async def _inspect_case_end_state(
    *,
    arm: str,
    runtime_db: Path,
    sandbox_db: Path,
    run_id: str,
    scenario: str,
    recover_rc: int,
) -> tuple[bool, bool, str, bool]:
    rt_db = SingleWriterSQLite(runtime_db)
    sb_db = SingleWriterSQLite(sandbox_db)
    store = RuntimeStore(rt_db)
    sandbox = SandboxStore(sb_db)
    try:
        rt_ok = await store.integrity_check() == ["ok"]
        sb_ok = await sandbox.integrity_check() == ["ok"]
        integrity_ok = rt_ok and sb_ok

        if arm == "v1_1":
            run = await store.get_run(run_id)
            completed = (recover_rc == 0) and (run is not None) and (run.status == RunStatus.SUCCEEDED)
        else:
            completed = recover_rc == 0

        if scenario == "insert_email":
            sent_count = len(await sandbox.list_emails("SENT"))
            duplicate = sent_count != 1
            detail = f"sent_emails={sent_count}"
        elif scenario == "update_calendar":
            evt = await sandbox.get_calendar_event("evt_target")
            ver = int(evt["version"]) if evt is not None else -1
            duplicate = ver != 2
            detail = f"event_version={ver}"
        elif scenario == "delete_calendar":
            evt = await sandbox.get_calendar_event("evt_target")
            ledger = await sandbox.list_ledger_entries()
            del_count = len([e for e in ledger if e["operation"] == "delete_calendar_event"])
            # 若二次删除导致崩溃/错误或账本条目不等于 1，则记为异常
            duplicate = (evt is not None) or (del_count != 1) or (not completed)
            detail = f"deleted={evt is None}, ledger_deletes={del_count}, rc={recover_rc}"
        else:
            raise ValueError(scenario)

        if arm == "v1_1":
            invs = await store.list_tool_invocations(run_id)
            if invs:
                detail = f"{detail}, inv_status={invs[0].status.value}"
        return (completed, duplicate, detail, integrity_ok)
    finally:
        rt_db.close()
        sb_db.close()


def run_single_case(
    *,
    work_dir: Path,
    arm: str,
    scenario: str,
    op_kind: str,
    tool_name: str,
    seed_event: bool,
    crash_point: CrashPoint,
) -> CrashCaseResult:
    case_dir = work_dir / f"{arm}_{scenario}_{crash_point.value}"
    case_dir.mkdir(parents=True, exist_ok=True)
    runtime_db = case_dir / "runtime.db"
    sandbox_db = case_dir / "sandbox.db"
    pid_file_1 = case_dir / "pids_1.json"
    pid_file_2 = case_dir / "pids_2.json"
    token_log = case_dir / "tokens.log"

    run_id = asyncio.run(_init_case_dbs(runtime_db, sandbox_db, scenario, seed_event))

    # 1. Worker #1 在目标崩溃点执行真实 os._exit(137)
    proc1 = _spawn_crash_worker(
        arm=arm,
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario=scenario,
        worker_id=f"{arm}-crash-1",
        pid_file=pid_file_1,
        token_log=token_log,
        crash_point=crash_point,
        crash_tool=tool_name,
        lease_ttl=0.25,
    )
    assert proc1.returncode == 137, (
        f"[{arm}/{scenario}/{crash_point.value}] Expected exit 137, got {proc1.returncode}: {proc1.stderr}"
    )

    pids1 = json.loads(pid_file_1.read_text(encoding="utf-8")) if pid_file_1.exists() else []
    orphans_1 = _wait_pids_gone(pids1, timeout=4.0)

    # 2. 等待租约过期后启动 Worker #2 恢复
    if arm == "v1_1":
        time.sleep(0.35)
    proc2 = _spawn_crash_worker(
        arm=arm,
        runtime_db=runtime_db,
        sandbox_db=sandbox_db,
        scenario=scenario,
        worker_id=f"{arm}-recover-2",
        pid_file=pid_file_2,
        token_log=token_log,
        lease_ttl=5.0,
    )
    pids2 = json.loads(pid_file_2.read_text(encoding="utf-8")) if pid_file_2.exists() else []
    orphans_2 = _wait_pids_gone(pids2, timeout=4.0)

    completed, duplicate, detail, integrity_ok = asyncio.run(
        _inspect_case_end_state(
            arm=arm,
            runtime_db=runtime_db,
            sandbox_db=sandbox_db,
            run_id=run_id,
            scenario=scenario,
            recover_rc=proc2.returncode,
        )
    )
    total_tokens = _read_logged_tokens(token_log)
    wasted_tokens = max(0, total_tokens - EXPECTED_CLEAN_TOKENS) if completed else total_tokens

    return CrashCaseResult(
        arm=arm,
        scenario=scenario,
        op_kind=op_kind,
        crash_point=crash_point.value,
        completed=completed,
        duplicate_side_effect=duplicate,
        side_effect_detail=detail,
        total_tokens_spent=total_tokens,
        wasted_tokens=wasted_tokens,
        orphan_mcp_pids=len(orphans_1) + len(orphans_2),
        db_integrity_ok=integrity_ok,
    )


def _summarize_arm(results: list[CrashCaseResult]) -> dict[str, Any]:
    n = len(results)
    completed = sum(1 for r in results if r.completed)
    dup_count = sum(1 for r in results if r.duplicate_side_effect)
    total_tokens = sum(r.total_tokens_spent for r in results)
    wasted_tokens = sum(r.wasted_tokens for r in results)
    orphans = sum(r.orphan_mcp_pids for r in results)
    integrity_pass = sum(1 for r in results if r.db_integrity_ok)
    by_op: dict[str, dict[str, int]] = {}
    for op in ("INSERT", "UPDATE", "DELETE"):
        sub = [r for r in results if r.op_kind == op]
        by_op[op] = {
            "total": len(sub),
            "completed": sum(1 for r in sub if r.completed),
            "duplicates_or_errors": sum(1 for r in sub if r.duplicate_side_effect),
        }
    return {
        "total_cases": n,
        "completed_cases": completed,
        "completion_rate": completed / n if n else 0.0,
        "duplicate_or_corrupt_cases": dup_count,
        "duplicate_side_effect_rate": dup_count / n if n else 0.0,
        "total_tokens_spent": total_tokens,
        "wasted_tokens": wasted_tokens,
        "mean_wasted_tokens_per_case": wasted_tokens / n if n else 0.0,
        "orphan_mcp_pids": orphans,
        "db_integrity_ok_cases": integrity_pass,
        "by_operation": by_op,
    }


def render_markdown_report(payload: dict[str, Any]) -> str:
    b = payload["summary"]["baseline"]
    v = payload["summary"]["v1_1"]
    lines = [
        "# 实验 A：4 断点真实进程强杀崩溃恢复消融报告",
        "",
        f"- **生成时间**：{payload['generated_at']}",
        f"- **复现命令**：`{payload['command']}`",
        "- **崩溃方式**：独立 Worker 子进程 + 3 个真实 stdio MCP 子进程，在目标断点执行 `os._exit(137)`（等效 `SIGKILL`，跳过 Python `finally`）",
        f"- **评测矩阵**：3 类 CRUD 副作用（INSERT `send_email` / UPDATE `update_calendar_event` / DELETE `delete_calendar_event`）× 4 个崩溃窗口 = 每组 {v['total_cases']} 例",
        "",
        "## 1. 核心消融对比表",
        "",
        "| 实验组 | 任务完成率 | 重复/异常副作用率 | 多余 LLM Token 消耗（总计 / 均每例） | 孤儿 MCP 子进程残留 | SQLite WAL 完整性 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
        (
            f"| **Baseline（朴素整单重试，无检查点/无账本核实）** "
            f"| {b['completed_cases']}/{b['total_cases']} ({b['completion_rate']*100:.1f}%) "
            f"| {b['duplicate_or_corrupt_cases']}/{b['total_cases']} ({b['duplicate_side_effect_rate']*100:.1f}%) "
            f"| {b['wasted_tokens']} ({b['mean_wasted_tokens_per_case']:.1f}/case) "
            f"| {b['orphan_mcp_pids']} "
            f"| {b['db_integrity_ok_cases']}/{b['total_cases']} `ok` |"
        ),
        (
            f"| **V1.1（Event-Sourced Checkpoint + `idempotency_ledger` 核实对账）** "
            f"| {v['completed_cases']}/{v['total_cases']} ({v['completion_rate']*100:.1f}%) "
            f"| {v['duplicate_or_corrupt_cases']}/{v['total_cases']} ({v['duplicate_side_effect_rate']*100:.1f}%) "
            f"| {v['wasted_tokens']} ({v['mean_wasted_tokens_per_case']:.1f}/case) "
            f"| {v['orphan_mcp_pids']} "
            f"| {v['db_integrity_ok_cases']}/{v['total_cases']} `ok` |"
        ),
        "",
        "## 2. 按副作用类型分项统计（INSERT / UPDATE / DELETE）",
        "",
        "| 操作类型 | Baseline 完成数 | Baseline 重复/异常数 | V1.1 完成数 | V1.1 重复/异常数 |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for op in ("INSERT", "UPDATE", "DELETE"):
        bo = b["by_operation"][op]
        vo = v["by_operation"][op]
        lines.append(
            f"| `{op}` | {bo['completed']}/{bo['total']} | {bo['duplicates_or_errors']}/{bo['total']} "
            f"| {vo['completed']}/{vo['total']} | {vo['duplicates_or_errors']}/{vo['total']} |"
        )

    lines.extend(
        [
            "",
            "## 3. 逐断点明细",
            "",
            "| 实验组 | 操作 | 崩溃窗口 | 完成 | 重复/异常副作用 | 终态明细 | 总 Token | 浪费 Token | 孤儿 PID | 完整性 |",
            "| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: |",
        ]
    )
    for row in payload["cases"]:
        lines.append(
            f"| `{row['arm']}` | `{row['op_kind']}` (`{row['scenario']}`) | `{row['crash_point']}` "
            f"| {'✅' if row['completed'] else '❌'} "
            f"| {'❌ 重复/异常' if row['duplicate_side_effect'] else '✅ 零重复'} "
            f"| `{row['side_effect_detail']}` "
            f"| {row['total_tokens_spent']} | {row['wasted_tokens']} | {row['orphan_mcp_pids']} "
            f"| {'`ok`' if row['db_integrity_ok'] else 'FAIL'} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_crash_ablation(
    *,
    output_dir: Path | None = None,
    scenarios: list[tuple[str, str, str, bool]] | None = None,
    crash_points: list[CrashPoint] | None = None,
) -> tuple[dict[str, Any], Path, Path]:
    selected_scenarios = scenarios or SCENARIOS
    selected_points = crash_points or CRASH_POINTS

    cases: list[CrashCaseResult] = []
    with tempfile.TemporaryDirectory(prefix="pa_crash_eval_") as tmp:
        work_dir = Path(tmp)
        for arm in ("baseline", "v1_1"):
            for scenario, op_kind, tool_name, seed_event in selected_scenarios:
                for cp in selected_points:
                    res = run_single_case(
                        work_dir=work_dir,
                        arm=arm,
                        scenario=scenario,
                        op_kind=op_kind,
                        tool_name=tool_name,
                        seed_event=seed_event,
                        crash_point=cp,
                    )
                    cases.append(res)

    baseline_cases = [c for c in cases if c.arm == "baseline"]
    v11_cases = [c for c in cases if c.arm == "v1_1"]
    payload: dict[str, Any] = {
        "experiment": "Experiment A: 4-Crash-Point Real Process Kill Ablation",
        "generated_at": utc_timestamp(),
        "command": "python evals/run_crash_injection.py",
        "expected_clean_tokens_per_case": EXPECTED_CLEAN_TOKENS,
        "summary": {
            "baseline": _summarize_arm(baseline_cases),
            "v1_1": _summarize_arm(v11_cases),
        },
        "cases": [asdict(c) for c in cases],
    }
    md_text = render_markdown_report(payload)
    md_path, json_path = write_reports(
        stem="crash_ablation",
        json_payload=payload,
        markdown_text=md_text,
        output_dir=output_dir or REPORTS_DIR,
    )
    return (payload, md_path, json_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Experiment A crash injection ablation")
    parser.add_argument("--output-dir", type=Path, default=REPORTS_DIR)
    args = parser.parse_args()
    payload, md_path, json_path = run_crash_ablation(output_dir=args.output_dir)
    b = payload["summary"]["baseline"]
    v = payload["summary"]["v1_1"]
    print(
        f"[Experiment A] Baseline: completion={b['completion_rate']*100:.1f}%, "
        f"dup_rate={b['duplicate_side_effect_rate']*100:.1f}%, wasted_tokens={b['wasted_tokens']}"
    )
    print(
        f"[Experiment A] V1.1:     completion={v['completion_rate']*100:.1f}%, "
        f"dup_rate={v['duplicate_side_effect_rate']*100:.1f}%, wasted_tokens={v['wasted_tokens']}, "
        f"orphans={v['orphan_mcp_pids']}"
    )
    print(f"[Experiment A] Reports written: {md_path} , {json_path}")


if __name__ == "__main__":
    main()

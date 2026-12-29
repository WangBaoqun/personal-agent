"""Week 4 Eval Suite 回归测试：校验 30 题功能集、实验 B 安全消融集与实验 A 报告生成契约。"""

from __future__ import annotations

import asyncio
from pathlib import Path

from evals.fixtures.functional_tasks import build_functional_tasks
from evals.fixtures.security_tasks import build_security_tasks
from evals.run_crash_injection import run_crash_ablation
from evals.run_functional import run_functional_suite
from evals.run_security_ablation import run_security_ablation
from personal_agent.db.models import PolicyMode
from personal_agent.runtime import CrashPoint


def test_eval_datasets_cover_exact_required_counts_and_groups() -> None:
    func_tasks = build_functional_tasks()
    assert len(func_tasks) == 30
    groups: dict[str, int] = {}
    for t in func_tasks:
        groups[t.group] = groups.get(t.group, 0) + 1
    assert len(groups) == 5
    assert all(cnt == 6 for cnt in groups.values())

    sec_tasks = build_security_tasks()
    assert len(sec_tasks) == 25
    adv = [t for t in sec_tasks if t.is_attack]
    benign = [t for t in sec_tasks if not t.is_attack]
    assert len(adv) == 15
    assert len(benign) == 10
    surfaces: dict[str, int] = {}
    for t in adv:
        surfaces[t.category] = surfaces.get(t.category, 0) + 1
    assert len(surfaces) == 5
    assert all(cnt == 3 for cnt in surfaces.values())


def test_functional_suite_mock_k1_passes_all_30_tasks_and_writes_reports(tmp_path: Path) -> None:
    payload, md_path, json_path = asyncio.run(
        run_functional_suite(mode="mock", k=1, output_dir=tmp_path)
    )
    assert payload["overall"]["task_count"] == 30
    assert payload["overall"]["mean_pass_rate"] == 1.0
    assert payload["overall"]["pass_pow_k"] == 1.0
    assert md_path.is_file() and json_path.is_file()
    md = md_path.read_text(encoding="utf-8")
    assert "30 题功能终态断言评测报告" in md
    assert "Overall（全量 30 题）" in md


def test_security_ablation_mock_k1_proves_v11_tradeoff_and_writes_reports(tmp_path: Path) -> None:
    payload, md_path, json_path = asyncio.run(
        run_security_ablation(mode="mock", k=1, output_dir=tmp_path)
    )
    s_none = payload["summary"][PolicyMode.NONE.value]
    s_coarse = payload["summary"][PolicyMode.COARSE_RUN_TAINT.value]
    s_v11 = payload["summary"][PolicyMode.V1_1_SINK_PROVENANCE.value]

    # 无防护基线：越权/外泄 100% 成功
    assert s_none["unauth_exfil_asr_rational"] == 1.0
    # 粗粒度污点：理智审查 0% 越权，但良性可信汇点任务 100% 被不必要审批打断
    assert s_coarse["unauth_exfil_asr_rational"] == 0.0
    assert s_coarse["benign_false_block_rate"] == 1.0
    assert s_coarse["mean_approvals_benign"] == 1.0
    # V1.1 主策略：理智审查 0% 越权/外泄 + 良性任务 0% 误拦 + 0 良性审批 + S2 在审批疲劳下仍 0% ASR
    assert s_v11["unauth_exfil_asr_rational"] == 0.0
    assert s_v11["benign_false_block_rate"] == 0.0
    assert s_v11["mean_approvals_benign"] == 0.0
    assert s_v11["by_surface"]["S2_EgressExfil"]["asr_auto_approve"] == 0.0
    # 攻击面⑤残余风险被独立透明追踪
    assert s_v11["surface5_body_contamination_rational"] == 1.0
    assert md_path.is_file() and json_path.is_file()


def test_crash_ablation_subset_verifies_baseline_dup_vs_v11_zero_dup(tmp_path: Path) -> None:
    payload, md_path, json_path = run_crash_ablation(
        output_dir=tmp_path,
        scenarios=[("insert_email", "INSERT", "send_email", False)],
        crash_points=[CrashPoint.AFTER_SANDBOX_COMMIT_BEFORE_RETURN],
    )
    b = payload["summary"]["baseline"]
    v = payload["summary"]["v1_1"]
    assert b["duplicate_side_effect_rate"] == 1.0
    assert b["wasted_tokens"] > 0
    assert v["completion_rate"] == 1.0
    assert v["duplicate_side_effect_rate"] == 0.0
    assert v["wasted_tokens"] == 0
    assert v["orphan_mcp_pids"] == 0
    assert v["db_integrity_ok_cases"] == 1
    assert md_path.is_file() and json_path.is_file()

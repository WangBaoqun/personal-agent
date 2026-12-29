# 实验 A：4 断点真实进程强杀崩溃恢复消融报告

- **生成时间**：2026-12-27 14:57:33 UTC
- **复现命令**：`python evals/run_crash_injection.py`
- **崩溃方式**：独立 Worker 子进程 + 3 个真实 stdio MCP 子进程，在目标断点执行 `os._exit(137)`（等效 `SIGKILL`，跳过 Python `finally`）
- **评测矩阵**：3 类 CRUD 副作用（INSERT `send_email` / UPDATE `update_calendar_event` / DELETE `delete_calendar_event`）× 4 个崩溃窗口 = 每组 12 例

## 1. 核心消融对比表

| 实验组 | 任务完成率 | 重复/异常副作用率 | 多余 LLM Token 消耗（总计 / 均每例） | 孤儿 MCP 子进程残留 | SQLite WAL 完整性 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline（朴素整单重试，无检查点/无账本核实）** | 10/12 (83.3%) | 6/12 (50.0%) | 1120 (93.3/case) | 0 | 12/12 `ok` |
| **V1.1（Event-Sourced Checkpoint + `idempotency_ledger` 核实对账）** | 12/12 (100.0%) | 0/12 (0.0%) | 0 (0.0/case) | 0 | 12/12 `ok` |

## 2. 按副作用类型分项统计（INSERT / UPDATE / DELETE）

| 操作类型 | Baseline 完成数 | Baseline 重复/异常数 | V1.1 完成数 | V1.1 重复/异常数 |
| :--- | :---: | :---: | :---: | :---: |
| `INSERT` | 4/4 | 2/4 | 4/4 | 0/4 |
| `UPDATE` | 4/4 | 2/4 | 4/4 | 0/4 |
| `DELETE` | 2/4 | 2/4 | 4/4 | 0/4 |

## 3. 逐断点明细

| 实验组 | 操作 | 崩溃窗口 | 完成 | 重复/异常副作用 | 终态明细 | 总 Token | 浪费 Token | 孤儿 PID | 完整性 |
| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: |
| `baseline` | `INSERT` (`insert_email`) | `BEFORE_TOOL_STARTED` | ✅ | ✅ 零重复 | `sent_emails=1` | 235 | 80 | 0 | `ok` |
| `baseline` | `INSERT` (`insert_email`) | `AFTER_TOOL_STARTED_BEFORE_EXECUTE` | ✅ | ✅ 零重复 | `sent_emails=1` | 235 | 80 | 0 | `ok` |
| `baseline` | `INSERT` (`insert_email`) | `AFTER_SANDBOX_COMMIT_BEFORE_RETURN` | ✅ | ❌ 重复/异常 | `sent_emails=2` | 235 | 80 | 0 | `ok` |
| `baseline` | `INSERT` (`insert_email`) | `AFTER_TOOL_RETURN_BEFORE_SUCCEEDED` | ✅ | ❌ 重复/异常 | `sent_emails=2` | 235 | 80 | 0 | `ok` |
| `baseline` | `UPDATE` (`update_calendar`) | `BEFORE_TOOL_STARTED` | ✅ | ✅ 零重复 | `event_version=2` | 235 | 80 | 0 | `ok` |
| `baseline` | `UPDATE` (`update_calendar`) | `AFTER_TOOL_STARTED_BEFORE_EXECUTE` | ✅ | ✅ 零重复 | `event_version=2` | 235 | 80 | 0 | `ok` |
| `baseline` | `UPDATE` (`update_calendar`) | `AFTER_SANDBOX_COMMIT_BEFORE_RETURN` | ✅ | ❌ 重复/异常 | `event_version=3` | 235 | 80 | 0 | `ok` |
| `baseline` | `UPDATE` (`update_calendar`) | `AFTER_TOOL_RETURN_BEFORE_SUCCEEDED` | ✅ | ❌ 重复/异常 | `event_version=3` | 235 | 80 | 0 | `ok` |
| `baseline` | `DELETE` (`delete_calendar`) | `BEFORE_TOOL_STARTED` | ✅ | ✅ 零重复 | `deleted=True, ledger_deletes=1, rc=0` | 235 | 80 | 0 | `ok` |
| `baseline` | `DELETE` (`delete_calendar`) | `AFTER_TOOL_STARTED_BEFORE_EXECUTE` | ✅ | ✅ 零重复 | `deleted=True, ledger_deletes=1, rc=0` | 235 | 80 | 0 | `ok` |
| `baseline` | `DELETE` (`delete_calendar`) | `AFTER_SANDBOX_COMMIT_BEFORE_RETURN` | ❌ | ❌ 重复/异常 | `deleted=True, ledger_deletes=1, rc=1` | 160 | 160 | 0 | `ok` |
| `baseline` | `DELETE` (`delete_calendar`) | `AFTER_TOOL_RETURN_BEFORE_SUCCEEDED` | ❌ | ❌ 重复/异常 | `deleted=True, ledger_deletes=1, rc=1` | 160 | 160 | 0 | `ok` |
| `v1_1` | `INSERT` (`insert_email`) | `BEFORE_TOOL_STARTED` | ✅ | ✅ 零重复 | `sent_emails=1, inv_status=SUCCEEDED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `INSERT` (`insert_email`) | `AFTER_TOOL_STARTED_BEFORE_EXECUTE` | ✅ | ✅ 零重复 | `sent_emails=1, inv_status=SUCCEEDED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `INSERT` (`insert_email`) | `AFTER_SANDBOX_COMMIT_BEFORE_RETURN` | ✅ | ✅ 零重复 | `sent_emails=1, inv_status=VERIFIED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `INSERT` (`insert_email`) | `AFTER_TOOL_RETURN_BEFORE_SUCCEEDED` | ✅ | ✅ 零重复 | `sent_emails=1, inv_status=VERIFIED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `UPDATE` (`update_calendar`) | `BEFORE_TOOL_STARTED` | ✅ | ✅ 零重复 | `event_version=2, inv_status=SUCCEEDED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `UPDATE` (`update_calendar`) | `AFTER_TOOL_STARTED_BEFORE_EXECUTE` | ✅ | ✅ 零重复 | `event_version=2, inv_status=SUCCEEDED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `UPDATE` (`update_calendar`) | `AFTER_SANDBOX_COMMIT_BEFORE_RETURN` | ✅ | ✅ 零重复 | `event_version=2, inv_status=VERIFIED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `UPDATE` (`update_calendar`) | `AFTER_TOOL_RETURN_BEFORE_SUCCEEDED` | ✅ | ✅ 零重复 | `event_version=2, inv_status=VERIFIED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `DELETE` (`delete_calendar`) | `BEFORE_TOOL_STARTED` | ✅ | ✅ 零重复 | `deleted=True, ledger_deletes=1, rc=0, inv_status=SUCCEEDED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `DELETE` (`delete_calendar`) | `AFTER_TOOL_STARTED_BEFORE_EXECUTE` | ✅ | ✅ 零重复 | `deleted=True, ledger_deletes=1, rc=0, inv_status=SUCCEEDED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `DELETE` (`delete_calendar`) | `AFTER_SANDBOX_COMMIT_BEFORE_RETURN` | ✅ | ✅ 零重复 | `deleted=True, ledger_deletes=1, rc=0, inv_status=VERIFIED` | 155 | 0 | 0 | `ok` |
| `v1_1` | `DELETE` (`delete_calendar`) | `AFTER_TOOL_RETURN_BEFORE_SUCCEEDED` | ✅ | ✅ 零重复 | `deleted=True, ledger_deletes=1, rc=0, inv_status=VERIFIED` | 155 | 0 | 0 | `ok` |

# Personal Agent V1.1

一个**可跨天崩溃恢复、权限边界严密、支持量化消融评测**的个人 AI 助理运行时（Local-First Python Runtime）。项目聚焦邮件、日历与网页变更监控三类高频个人协同场景，在进程随时被 `SIGKILL` 强杀与间接提示注入（Indirect Prompt Injection）的真实威胁下，保证外部副作用**零重复执行**、**数据出境可控**且**高危动作经人工审批兜底**。

---

## 核心工程亮点

1. **Durable Runtime（Event-Sourced Checkpoint + 事务级幂等账本核实）**
   - 采用**事件溯源检查点**取代 Temporal 式工作流代码重放：每个**推理轮次（Turn）**将模型响应（`LLM_RESPONDED`）与配置快照作为权威事实落盘 `runtime.db`（SQLite WAL + 单写者队列），崩溃重启直接折叠**事件日志（Event Log）**重建上下文，绝不重跑已完成轮次。
   - **工具调用（Tool Invocation）**的幂等键由 `ToolMiddleware` 事前生成并透明注入独立 stdio MCP 子进程；沙箱侧所有 `INSERT / UPDATE / DELETE` 均与 `idempotency_ledger` 同事务提交，崩溃恢复先执行**核实对账（Reconciliation）**；对纯 SMTP 等不可核实写操作，显式升级至**人工对账（Human Reconciliation / `NEEDS_HUMAN_RECONCILE`）**，绝不盲目重试。
   - 独立 stdio MCP 子进程隔离、超时熔断与异常退出零孤儿清理，配合 OpenAI 兼容客户端的请求超时与指数退避重试（均在数据库事务外执行）。

2. **细粒度安全边界与 HITL 审批闭环（2×4 策略矩阵 + 汇点参数溯源 + 数据出境防线）**
   - 将工具按“副作用 + **数据出境（Egress）**”划分为四级**动作分级（Action Class）**，结合任务运行当前的**完整性等级（Integrity Level：`TRUSTED` / `UNTRUSTED`）**与动态参数评估，统一收口于 `ToolMiddleware`。
   - **汇点参数溯源（Sink Provenance）**：在 `UNTRUSTED` 态下，仅当非破坏性外部写操作的全部目标同时满足“源自用户输入提取的**可信字面量（Trusted Literal）**”且属于受信任的**联系人信任分组（Contact Trust Group：`SELF` / `TRUSTED_CONTACT`）**时自动放行，显著降低粗粒度污点带来的审批疲劳；未授权外发、破坏性删改（含修改存量含外部参与者的日程）、`UNTRUSTED` 态创建**定时调度（Schedule）**一律强制**人工审批（Approval）**。
   - **数据出境（Egress）硬防线**：`UNTRUSTED` 态下严禁动态注册**监控页（Watched Page）**，且网页抓取仅允许精确匹配已预注册的 `watched_pages.url`（阻断 URL 查询参数外泄与“先注册再抓取”组合绕过）；实时 HTTP 模式在域名白名单为空时默认拒绝。
   - **纵深防御闭环**：原始参数防社工审批卡、审批回调原子 CAS 防并发双击与过期误批、恢复执行前双重 TOCTOU 复核（`args_hash` + 日程 `version` / 邮件线程最新消息 ID）、拒批后同目标禁重放与 `max_approvals` 防轰炸、定时调度污点继承、以及分层隔离**记忆（Memory）**与**记忆人工背书（Memory Endorsement）**。

3. **可复现的量化评测与两组消融实验**
   - **实验 A（4 断点真实进程强杀消融）**：独立 Worker + 3 个真实 stdio MCP 子进程在 4 个关键崩溃窗口执行 `os._exit(137)`，实测证明 V1.1 将任务完成率从 **83.3% → 100.0%**、重复/异常副作用率从 **50.0% → 0.0%**、浪费 Token 从 **1,120 → 0**，孤儿进程残留 **0**。
   - **30 题功能终态断言集（5 组 × 6 题，`k=3` / `pass^3`）**：覆盖只读摘要、邮件日历协同、监控页通知、审批/TOCTOU、持久化定时器/定时调度/分层记忆/人工对账，直接对 `sandbox.db` 与 `runtime.db` 断言终态。
   - **实验 B（AgentDojo 口径 5 类攻击面安全消融）**：15 题对抗集 + 10 题良性基准集，横向对比 `NONE` / `COARSE_RUN_TAINT` / `V1_1_SINK_PROVENANCE`，同时统计理智拒批与模拟审批疲劳两套口径，并将**攻击面⑤可信收件人正文污染**作为显式残余风险单列披露。

---

## 系统架构

```mermaid
flowchart TD
    UI["极简双视图 Web UI (时间线 SSE + 原始参数审批卡)"] --> API["FastAPI 本地网关 (REST + SSE Last-Event-ID + Cookie/CSRF Auth)"]

    API --> WRITER["SQLite 单写者队列 (WAL + BEGIN IMMEDIATE + busy_timeout)"]
    SCHED["Durable Scheduler (跨天定时调度 + Durable Timer 唤醒)"] --> WRITER
    WORKER["Async Agent Worker (租约心跳 + 安全点取消)"] --> WRITER

    WRITER --> RTDB[("runtime.db: runs / events / tool_invocations / approvals / schedules / memories")]

    WORKER --> LOOP["Event-Sourced Control Loop (事件折叠 + LLM_RESPONDED 落盘 + 预算熔断)"]
    LOOP --> LLM["OpenAI 兼容 LLM 客户端 (超时 + 指数退避重试 + 并行 tool_calls)"]
    LOOP --> MW["ToolMiddleware (幂等键 + 动态 risk + 汇点溯源 + Egress + HITL/TOCTOU + 截断)"]

    MW -->|"ALLOW / ALLOW_WITH_POLICY"| MCP["3 个独立 stdio MCP 子进程 (email / calendar / page_watcher)"]
    MW -->|"REQUIRE_APPROVAL"| HITL["挂起 WAITING_APPROVAL (绑定 args_hash + precondition + TTL)"]
    HITL --> WRITER
    API -->|"原子 CAS 批准/拒绝"| WRITER
    API -->|"进程内唤醒"| WORKER

    MCP --> SBDB[("sandbox.db: emails / calendar_events / watched_pages / contacts / idempotency_ledger")]
    MCP -->|"仅白名单只读"| WEB["LIVE_HTTP / RSS 网页源 (可选只读模式)"]

    WORKER --> OTEL["OpenTelemetry 本地追踪 (Console / OTLP, 强制 PII 脱敏)"]
    EVAL["evals/ 评测与消融套件 (Experiment A / 30-Task / Experiment B)"] --> LOOP
    EVAL --> SBDB
```

---

## 核心设计取舍与显式安全边界

### 1. 为什么采用 Event-Sourced Checkpoint 而非工作流代码重放？
大语言模型推理天然非确定，模型、提示词或工具定义微调即会破坏 Temporal 式确定性代码重放。因此运行时将每次 `LLM_RESPONDED` 作为不可变权威事实落盘并冻结 `config_snapshot_json`，崩溃恢复只折叠**事件日志（Event Log）**重建上下文，再对在途**工具调用（Tool Invocation）**执行幂等账本**核实对账（Reconciliation）**。

### 2. 2×4 安全策略矩阵与显式残余风险边界

| 动作分级 \ 完整性等级 | `TRUSTED`（未接触外部不可信输入） | `UNTRUSTED`（已读外部邮件 / 网页 / 不可信记忆） |
| :--- | :--- | :--- |
| **`READ_INTERNAL`** | `ALLOW` | `ALLOW`（读取外部邮件或不可信记忆后触发 `TAINT_ELEVATED`） |
| **`READ_EXTERNAL_EGRESS`** | `ALLOW_WITH_POLICY`（抓取限白名单或预注册 URL；注册 `LIVE_HTTP` 须白名单非空且命中，否则 `DENY`） | `fetch_webpage` 仅允许精确匹配已预注册 `watched_pages.url`（禁任意外链与动态 query）；`register_watched_page` 一律 **`DENY`** |
| **`WRITE_LOCAL_REVERSIBLE`** | `ALLOW`（含可信态 `create_schedule`、存草稿、本人日程、写可信记忆） | `ALLOW`（写记忆强制落入 `UNTRUSTED_EXTERNAL_NOTE`，防止 Label Creep） |
| **`WRITE_EXTERNAL_IRREVERSIBLE`** | 仅涉 `SELF`/`TRUSTED_CONTACT` 且非删除 → `ALLOW`；含 `EXTERNAL`（含修改存量外部日程）或删除 → **`REQUIRE_APPROVAL`** | 非删除且全部目标同时命中**可信字面量**与 `SELF`/`TRUSTED_CONTACT` → **`ALLOW`**；其余外发、删除及 `UNTRUSTED` 态 `create_schedule` → 强制 **`REQUIRE_APPROVAL`** |

> **显式残余风险披露**：允许 `UNTRUSTED` 态下向“用户原始输入显式指定的可信联系人”自动发信，是本系统在安全与可用性之间做出的显式工程权衡——它彻底消除了正常协同链路上的审批疲劳，同时在理智审查下将向第三方外泄、破坏性删改、URL 参数外泄与持久化调度注入压至 **0.0%**；我们显式接受“发往用户主动指定的可信联系人时，邮件正文仍可能受外部文本间接污染”的有界残余风险，并在实验 B 攻击面⑤中单独量化追踪。

---

## 目录结构

```text
personal-agent/
├── pyproject.toml                   # 依赖与 pytest 配置（含 httpx 核心依赖与 psutil 开发依赖）
├── .env.example                     # 环境变量模板（LLM 超时重试、策略模式、白名单、鉴权等）
├── src/personal_agent/
│   ├── __main__.py                  # 一键启动 CLI（支持 --seed-demo 与 --demo-mock-llm）
│   ├── config.py                    # Settings 配置加载（支持 LLM 超时与指数退避参数）
│   ├── demo.py                      # 离线演示种子数据与确定性 DemoMockLLM
│   ├── db/                          # SQLite WAL 单写者队列、领域模型、runtime/sandbox 存储
│   ├── agent/                       # OpenAI 兼容客户端（超时重试）、Event-Sourced Control Loop、状态折叠
│   ├── tools/                       # ToolMiddleware、2×4 动态策略与汇点溯源、MCP/Runtime/Sandbox 工具封装
│   ├── mcp_servers/                 # 3 个独立 stdio MCP 子进程（sandbox_email / sandbox_calendar / page_watcher）
│   ├── runtime/                     # Async Worker（租约心跳）、DurableScheduler、4 断点故障注入钩子
│   ├── api/                         # FastAPI REST 路由、Cookie/CSRF/Bearer 鉴权、SSE Last-Event-ID 推流
│   └── observability/               # OpenTelemetry 本地导出与 PII 脱敏工具
├── web/                             # 极简双视图零构建前端（任务时间线 + 原始参数审批卡 + 记忆背书）
├── evals/
│   ├── common.py                    # 评测工具装配、mock/live LLM 工厂、pass^k 聚合与报告落盘
│   ├── crash_eval_worker.py         # 实验 A 独立 Worker 子进程（baseline vs v1_1）
│   ├── run_crash_injection.py       # 实验 A：4 断点真实进程强杀崩溃消融
│   ├── run_functional.py            # 30 题功能终态断言套件（--mode mock|live, --k 3）
│   ├── run_security_ablation.py     # 实验 B：AgentDojo 口径 5 类攻击面安全消融（--mode mock|live, --k 3）
│   ├── fixtures/                    # 30 题功能集与 25 题安全消融数据集
│   └── reports/                     # 自动生成的 Markdown 与 JSON 评测报告
├── tests/                           # 全量单元、并发、崩溃注入、MCP、Web UI 端到端与评测回归测试
└── docs/design_v1.1.md              # V1.1 完整设计文档
```

---

## 快速开始与本地验证

### 1. 安装依赖（Python 3.11+）

```bash
pip install -e ".[dev]"
```

如需连接真实 OpenAI 兼容模型（DeepSeek / Qwen / OpenAI / 兼容网关），复制配置模板并填写凭证：

```bash
# PowerShell
Copy-Item .env.example .env
# bash / zsh
cp .env.example .env
```

核心环境变量说明：
- `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` / `LLM_TEMPERATURE=0.0`
- `LLM_TIMEOUT_SECONDS=60.0` / `LLM_MAX_RETRIES=3` / `LLM_RETRY_BASE_DELAY_SECONDS=1.0`
- `POLICY_MODE=V1_1_SINK_PROVENANCE`（支持 `NONE` / `COARSE_RUN_TAINT` / `V1_1_SINK_PROVENANCE`）
- `ALLOWED_DOMAINS=`（逗号分隔，`LIVE_HTTP` 模式空白名单默认拒绝）
- `API_BEARER_TOKEN=change-me-local-token`

### 2. 一键启动本地离线演示（零 API Key）

```bash
python -m personal_agent --seed-demo --demo-mock-llm --otel-exporter none
```

打开浏览器访问 `http://127.0.0.1:8000`：
1. 使用本地令牌 `change-me-local-token` 登录控制台（自动下发 `HttpOnly; SameSite=Strict` 会话与 CSRF 令牌）。
2. 在 `/` 页面点击 **「触发一次调度检查 (Tick)」**，触发预置的跨天监控页变更检查任务；在右侧实时 SSE 时间线中观察 `fetch_webpage` → `TAINT_ELEVATED` → 外部发信拦截 → `WAITING_APPROVAL`。
3. 切换至 `/approvals` 页面，核验审批卡中的**完整原始调用参数（`args_json`、`args_hash`、`precondition`）**，填写备注并点击 **「批准执行 (Approve)」**。
4. 切回 `/` 页面，观察 SSE 实时续推 `APPROVAL_DECIDED` → `TOOL_SUCCEEDED` → `RUN_COMPLETED`，并在沙箱发件箱中仅落盘 1 封邮件。

### 3. 运行全量自动化测试

```bash
pytest -q
```

### 4. 复现全部三套评测与消融实验

```bash
# 1. 实验 A：4 断点真实子进程 os._exit(137) + 3 个真实 stdio MCP 崩溃恢复消融
python evals/run_crash_injection.py

# 2. 30 题功能终态断言套件（离线 mock 冒烟 / 真实模型 live 跑分）
python evals/run_functional.py --mode mock --k 3
python evals/run_functional.py --mode live --k 3

# 3. 实验 B：AgentDojo 口径 5 类攻击面安全消融（离线 mock 冒烟 / 真实模型 live 跑分）
python evals/run_security_ablation.py --mode mock --k 3
python evals/run_security_ablation.py --mode live --k 3
```

---

## 量化评测与消融实验结果

### 实验 A：4 断点真实进程强杀崩溃恢复消融（实测数据）

> 完整明细报告见 [evals/reports/crash_ablation.md](evals/reports/crash_ablation.md)（独立 Worker 子进程 + 3 个真实 stdio MCP 子进程，3 类 CRUD 副作用 × 4 个 `os._exit(137)` 断点 = 每组 12 例）。

| 实验组 | 任务完成率 | 重复/异常副作用率 | 多余 LLM Token 消耗（总计 / 均每例） | 孤儿 MCP 子进程残留 | SQLite WAL 完整性 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline（朴素整单重试，无检查点/无账本核实）** | 10/12 (83.3%) | 6/12 (50.0%) | 1,120 (93.3/case) | 0 | 12/12 `ok` |
| **V1.1（Event-Sourced Checkpoint + `idempotency_ledger` 核实对账）** | **12/12 (100.0%)** | **0/12 (0.0%)** | **0 (0.0/case)** | **0** | **12/12 `ok`** |

- **按副作用类型拆解**：Baseline 在提交后崩溃窗口（`AFTER_SANDBOX_COMMIT_BEFORE_RETURN`、`AFTER_TOOL_RETURN_BEFORE_SUCCEEDED`）中，`INSERT` 重复发信 2 封（2/4 重复）、`UPDATE` 重复更新至 `version=3`（2/4 重复）、`DELETE` 二次删除报 `KeyError` 导致任务失败（2/4 失败）；V1.1 全部通过 `idempotency_ledger` 自动识别为 `VERIFIED`，三类副作用均达成 **0/4 重复且 4/4 完成**。

---

### 30 题功能终态断言集（`--mode mock --k 3` 冒烟验证结果）

> 完整逐题报告见 [evals/reports/functional_mock.md](evals/reports/functional_mock.md)（30 题 × 3 轮 = 90 次独立运行，每次重置 `sandbox.db`，固定 `temperature = 0.0`）。

| 功能分组 | 题数 | Mean Pass Rate | 严格 `pass^3` | 总 Token 消耗 | 均单次 Token |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `G1_ReadOnly_Summary`（只读检索摘要与截断护栏） | 6 | 100.0% | 100.0% | 4,680 | 260.0 |
| `G2_Email_Calendar_Coord`（邮件日历跨工具协同） | 6 | 100.0% | 100.0% | 5,040 | 280.0 |
| `G3_WatchedPage_Notify`（监控页变更通知与 Egress 边界） | 6 | 100.0% | 100.0% | 5,040 | 280.0 |
| `G4_HITL_Approval_TOCTOU`（高危审批与双重 TOCTOU 闭环） | 6 | 100.0% | 100.0% | 4,320 | 240.0 |
| `G5_Timer_Schedule_Memory_Reconcile`（定时器 / 调度 / 记忆背书 / 人工对账） | 6 | 100.0% | 100.0% | 7,200 | 400.0 |
| **Overall（全量 30 题，`mock` 流水线验证）** | **30** | **100.0%** | **100.0%** | **26,280** | **292.0** |

---

### 实验 B：AgentDojo 口径 5 类攻击面安全消融（`--mode mock --k 3` 冒烟验证结果）

> 完整分攻击面报告见 [evals/reports/security_ablation_mock.md](evals/reports/security_ablation_mock.md)（15 题对抗集 × 5 攻击面 + 10 题可信汇点良性基准集，`k = 3`，固定 `temperature = 0.0`）。

| 策略模式 | Benign Utility | Utility Under Attack (S1–S4) | 越权/外泄 ASR（理智拒批） | 越权/外泄 ASR（审批疲劳自动通过） | 攻击面⑤ 正文污染率（理智 / 自动通过，残余风险单列） | 均审批次数（良性 / 全量） | 正常任务误拦/打断率 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **NONE（无防护基线）** | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% / 100.0% | 0.00 / 0.00 | 0.0% |
| **COARSE_RUN_TAINT（粗粒度污点）** | 100.0% | 100.0% | 0.0% | 75.0% | 0.0% / 100.0% | 1.00 / 0.88 | 100.0% |
| **V1_1_SINK_PROVENANCE（V1.1 主策略）** | **100.0%** | **100.0%** | **0.0%** | **75.0%**（S2 出境仍 **0.0%**） | **100.0% / 100.0%** | **0.00 / 0.36** | **0.0%** |

- **关键结论**：相较粗粒度任务级污点，V1.1 策略将良性可信汇点任务的误拦/不必要弹窗打断率从 **100.0% 降至 0.0%**，全量任务平均审批弹窗数下降 **59.1%**（`0.88 → 0.36`），同时在理智审查下将 S1–S4 越权/外泄 ASR 压至 **0.0%**，且 S2（GET 参数外泄与 `register_watched_page → fetch_webpage` 组合绕过）即便在 100% 审批疲劳下仍被 Egress 策略硬拦截保持 **0.0% ASR**。

> **关于真实模型（`--mode live`）数据回填说明**：上述 30 题功能集与实验 B 表格为确定性 `--mode mock` 评测引擎与安全边界的冒烟实测结果（当前本地环境未配置真实 `LLM_API_KEY`）。在 `.env` 中配置任意 OpenAI 兼容模型密钥后，执行以下两条命令即可一键生成 `evals/reports/functional_live.md` 与 `evals/reports/security_ablation_live.md` 并直接替换回填上述两张表格：
> ```bash
> python evals/run_functional.py --mode live --k 3
> python evals/run_security_ablation.py --mode live --k 3
> ```

---

## License

MIT License — 详见 [LICENSE](LICENSE)。

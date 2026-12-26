# Personal Agent V1.1 设计文档（Agent 开发 + 后端开发混合方向）

> **状态**：**已定稿（V1.1 锁定版）** — 经双轮对抗性审查收敛并确认全部前置决策，作为代码仓库 `D:\agent-projects\personal-agent` 初始化与实现的唯一真相源（SSOT）。
> **定位说明**：面向 AI Agent + 后端开发混合方向（实习 / 秋招），构建一个**可恢复、权限可控、可量化消融评测**的跨天个人助理（参考 Bud 形态：支持跨天定时监控外部信息变化、协同邮件与日历，并在高危外发动作前请求人工审批）。

---

## 1. 核心设计原则与 V1.1 关键演进

- **把 LLM 当作不可靠的异步外部依赖**：所有状态变更、工具调用与人工审批均以持久化事件日志为真相源，进程随时被 `SIGKILL` 后均可精确恢复。
- **工程边界清晰，拒绝概念套壳**：
  - 放弃不适用于非确定性 Agent 的“Temporal 代码重放 / `workflow_version` 映射”，统一采用 **Event-Sourced Checkpoint（状态由事件折叠，LLM 响应作为权威分支点落盘）**。
  - 放弃退化严重的纯 Run 级粗粒度污点，采用 **动态 `risk(args)` + 轻量汇点参数溯源（Sink Provenance）**，并将“数据出境（Egress）”纳入权限边界。
  - **MCP 的工程边界理由**：沙箱与只读工具通过独立 stdio MCP 子进程运行，提供进程级故障隔离与协议可互换性（未来可直接替换为第三方真实 MCP Server），主进程负责子进程超时熔断与异常退出后的孤儿清理。
- **范围极致收敛**：4 周内只打穿 3 个最能体现后端与 Agent 工程深度的深水区，非核心交互一律降级或移入 V2。

---

## 2. 已锁定的核心架构决策（V1.1 vs V2 边界）

| 维度 | V1.1 锁定方案 | 演进与取舍说明 |
| :--- | :--- | :--- |
| **代码仓库路径** | **`D:\agent-projects\personal-agent`** | 决策文档落盘于 `docs/design_v1.1.md`，后续代码初始化均以此目录为根。 |
| **LLM 接入协议** | **OpenAI 兼容接口（`openai` Python SDK `AsyncOpenAI`）** | 通过 `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` 配置，零厂商锁定，可一键切换 DeepSeek / Qwen / OpenAI / 兼容网关；复用标准并行 `tool_calls`、`tool_call_id` 与 `usage` Token 计费字段。 |
| **运行形态** | **纯本地 Python 单体**（`FastAPI` + `asyncio` Worker + 独立 stdio MCP 子进程） | 4 周内**不做** Docker/VPS 上云与 Telegram/飞书 Bot（移入 V2），集中精力打穿核心模块。 |
| **持久化存储** | **SQLite WAL 模式（单写者队列）** | 强制 `busy_timeout=5000` + `BEGIN IMMEDIATE`；禁止持事务等 LLM/MCP；预留 Postgres (`FOR UPDATE SKIP LOCKED`) 演进路径。 |
| **数据源策略** | **沙箱 SQLite + 1 个真实只读网页/RSS 源** | 评测 100% 跑可回滚的 `sandbox.db`；网页跟踪支持切换到真实 HTTP/RSS 只读抓取（受域名白名单保护），兼顾确定性评测与日常自用真实感。 |
| **Durable Runtime** | **Event-Sourced Checkpoint + 租约心跳 + `idempotency_ledger`** | 覆盖 `INSERT/UPDATE/DELETE` 幂等与核实；显式建模真实外部系统不可核实时的 `NEEDS_HUMAN_RECONCILE` 终态。 |
| **安全与 HITL** | **2×4 策略矩阵 + 动态 `risk(args)` + 轻量参数溯源（可信汇点自动放行）+ 记忆/定时任务污点防线** | 堵住 `READ` 网页 GET 外泄、审批卡片社工诱导、跨天业务态 TOCTOU、拒绝后连环弹窗与记忆表永久污染（Label Creep）；对用户显式指定的可信联系人外发自动放行，并明确记录残余内容级风险。 |
| **上下文护栏** | **V1 必备硬护栏**（HTML 纯文本化 + 工具输出硬截断 + `max_tokens`/`max_steps` 熔断） | 防止网页/长邮件在 V1 评测时直接打爆上下文；分层摘要压缩与 Prompt Cache 优化留到 V2。 |
| **Web UI 与可观测性** | **极简 2 页 Web UI**（时间线 SSE + 审批卡）+ **OTel 本地导出** | SSE 支持 `Last-Event-ID` 断线补推；明确 Event Log（恢复真相源）与 OTel（可丢诊断视图 + PII 脱敏）职责分离。 |
| **评测与消融** | **30 题终态断言（`k=3`）+ 4 断点真崩溃 + AgentDojo 口径注入评测 + 2 组消融实验** | 用可复现的对比数据证明 Durable Runtime 与细粒度安全策略的实际价值，杜绝“自证循环”。 |

---

## 3. 整体架构

```mermaid
flowchart TD
    UI["极简 Web UI (时间线 SSE + 审批面板)"] --> API["FastAPI 网关 (REST + SSE Last-Event-ID + Token/CSRF Auth)"]

    API --> WRITER["SQLite 单写者通道 (BEGIN IMMEDIATE + busy_timeout)"]
    SCHED["定时调度器 (DB 轮询 + asyncio.Event 唤醒)"] --> WRITER
    WORKER["Async Agent Worker (Lease 心跳 + 安全点取消)"] --> WRITER

    WRITER --> DB[("runtime.db (SQLite WAL): runs / events / tool_invocations / approvals / schedules / memories")]

    WORKER --> LOOP["Event-Sourced Control Loop (状态折叠 + LLM_RESPONDED 落盘 + 预算熔断)"]
    LOOP --> LLM["OpenAI 兼容 LLM 接口 (AsyncOpenAI + 并行 tool_calls)"]
    LOOP --> MW["Tool Middleware (幂等键生成 / 动态 risk / 参数溯源 / 输出截断 / HITL 收口)"]

    MW -->|"ALLOW / ALLOW_WITH_POLICY"| MCP_PROC["独立 stdio MCP 子进程 (超时熔断 + 孤儿清理)"]
    MW -->|"REQUIRE_APPROVAL"| HITL["挂起 WAITING_APPROVAL (写入 args_hash / precondition / expires_at)"]
    HITL --> WRITER
    API -->|"原子 CAS 批准/拒绝"| WRITER
    API -->|"唤醒事件"| WORKER

    MCP_PROC --> SANDBOX[("sandbox.db: emails / calendar_events / watched_pages / contacts / idempotency_ledger")]
    MCP_PROC -->|"仅白名单只读"| LIVE_WEB["真实 HTTP / RSS 网页源 (可选只读模式)"]

    WORKER --> OTEL["OpenTelemetry (本地 Console / Jaeger, PII 脱敏)"]
    EVAL["Eval Runner (30 题终态 / 4 断点 os._exit / 注入消融)"] --> API
    EVAL --> SANDBOX
```

---

## 4. 完整数据模型（SQLite WAL DDL）

所有连接初始化时强制执行：

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
```

### 4.1 运行时数据库（`runtime.db`）

```sql
-- 1. 任务主表：包含租约、冻结配置快照、预算熔断与污点状态
CREATE TABLE runs (
    id                    TEXT PRIMARY KEY,
    user_input            TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN (
                              'PENDING', 'RUNNING', 'WAITING_APPROVAL',
                              'WAITING_TIMER', 'NEEDS_HUMAN_RECONCILE',
                              'SUCCEEDED', 'FAILED', 'CANCELLED'
                          )),
    trigger_type          TEXT NOT NULL CHECK (trigger_type IN ('USER', 'SCHEDULE', 'TIMER')),
    trigger_id            TEXT,
    taint_level           TEXT NOT NULL DEFAULT 'TRUSTED' CHECK (taint_level IN ('TRUSTED', 'UNTRUSTED')),
    trusted_literals_json TEXT NOT NULL DEFAULT '[]',   -- 来自用户原始输入的可信字面量集合
    config_snapshot_json  TEXT NOT NULL,                -- 冻结 base_url / model / temperature / prompt_version / tool_schema_hash
    lease_owner           TEXT,
    lease_expires_at      TEXT,
    cancel_requested      INTEGER NOT NULL DEFAULT 0,   -- 1 表示已请求取消，在安全点生效
    token_used            INTEGER NOT NULL DEFAULT 0,
    max_tokens            INTEGER NOT NULL DEFAULT 32000,
    step_count            INTEGER NOT NULL DEFAULT 0,
    max_steps             INTEGER NOT NULL DEFAULT 20,
    approval_count        INTEGER NOT NULL DEFAULT 0,
    max_approvals         INTEGER NOT NULL DEFAULT 3,   -- 防注入连环审批轰炸上限
    error_message         TEXT,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);
CREATE INDEX idx_runs_claim ON runs(status, lease_expires_at);

-- 2. Append-only 事件日志（唯一恢复与审计真相源）
-- 注意：idempotency_key 不加 UNIQUE 约束，避免同一调用的多次事件/重试冲突
CREATE TABLE events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL REFERENCES runs(id),
    seq             INTEGER NOT NULL,
    turn_index      INTEGER,
    step_id         TEXT,                               -- 格式: "{turn_index}:{tool_call_id}"
    event_type      TEXT NOT NULL CHECK (event_type IN (
                        'RUN_CREATED', 'RUN_STARTED',
                        'LLM_STARTED', 'LLM_RESPONDED', 'LLM_FAILED',
                        'TOOL_STARTED', 'TOOL_SUCCEEDED', 'TOOL_FAILED',
                        'TOOL_VERIFIED', 'TOOL_RECONCILE_UNKNOWN',
                        'TAINT_ELEVATED',
                        'APPROVAL_REQUESTED', 'APPROVAL_DECIDED', 'APPROVAL_EXPIRED',
                        'TIMER_SET', 'TIMER_FIRED',
                        'RUN_SUSPENDED', 'RUN_RESUMED',
                        'RUN_COMPLETED', 'RUN_FAILED', 'RUN_CANCELLED'
                    )),
    payload_json    TEXT NOT NULL,
    idempotency_key TEXT,
    created_at      TEXT NOT NULL,
    UNIQUE(run_id, seq)
);
CREATE INDEX idx_events_run_step ON events(run_id, step_id);
CREATE INDEX idx_events_idem ON events(idempotency_key) WHERE idempotency_key IS NOT NULL;

-- 3. 单步工具调用状态机表（彻底解决事件重复键与并行 tool_calls 崩溃恢复）
CREATE TABLE tool_invocations (
    idempotency_key       TEXT PRIMARY KEY,             -- Middleware 生成: sha256(f"{run_id}:{step_id}")
    run_id                TEXT NOT NULL REFERENCES runs(id),
    turn_index            INTEGER NOT NULL,
    tool_call_id          TEXT NOT NULL,
    step_id               TEXT NOT NULL,                -- "{turn_index}:{tool_call_id}"
    tool_name             TEXT NOT NULL,
    args_json             TEXT NOT NULL,
    args_hash             TEXT NOT NULL,                -- canonical JSON sha256
    action_class          TEXT NOT NULL,                -- 4 级动作分类
    risk_level            TEXT NOT NULL,                -- 动态 risk(args) 计算结果
    status                TEXT NOT NULL CHECK (status IN (
                              'STARTED', 'WAITING_APPROVAL', 'EXECUTING',
                              'SUCCEEDED', 'VERIFIED', 'FAILED', 'REJECTED', 'UNKNOWN'
                          )),
    result_json           TEXT,                         -- 完整原始结果落盘
    truncated_result_text TEXT,                         -- 注入 LLM 上下文的截断文本
    error_message         TEXT,
    attempt_count         INTEGER NOT NULL DEFAULT 0,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL,
    UNIQUE(run_id, step_id)
);

-- 4. 人工审批表（绑定原始参数哈希、过期时间与跨天业务前置条件）
CREATE TABLE approvals (
    id                TEXT PRIMARY KEY,
    run_id            TEXT NOT NULL REFERENCES runs(id),
    step_id           TEXT NOT NULL,
    idempotency_key   TEXT NOT NULL REFERENCES tool_invocations(idempotency_key),
    tool_name         TEXT NOT NULL,
    args_json         TEXT NOT NULL,                    -- UI 强制展示完整原始参数
    args_hash         TEXT NOT NULL,                    -- 执行前二次校验防 TOCTOU
    risk_level        TEXT NOT NULL,
    risk_reason       TEXT NOT NULL,                    -- 仅作辅助提示，不得替代原始参数
    precondition_json TEXT,                             -- 跨天业务快照（如 thread_last_msg_id / event_version）
    status            TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
    expires_at        TEXT NOT NULL,
    decided_by        TEXT,
    decision_note     TEXT,
    decided_at        TEXT,
    created_at        TEXT NOT NULL
);
CREATE INDEX idx_approvals_pending ON approvals(status, expires_at);

-- 5. 跨天定时调度与 Durable Timer 表（强制继承创建者污点）
CREATE TABLE schedules (
    id               TEXT PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind IN ('WATCH_PAGE', 'CRON_TASK', 'RUN_TIMER')),
    target_run_id    TEXT REFERENCES runs(id),          -- 仅 RUN_TIMER 使用，唤醒指定休眠 Run
    instruction      TEXT NOT NULL,
    target_url       TEXT,
    interval_seconds INTEGER,
    next_run_at      TEXT NOT NULL,
    creator_trust    TEXT NOT NULL CHECK (creator_trust IN ('TRUSTED', 'UNTRUSTED')),
    last_dedup_key   TEXT,                              -- 防止调度器重启重复触发同一窗口
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);
CREATE INDEX idx_schedules_due ON schedules(enabled, next_run_at);

-- 6. 分层隔离记忆表（防 Label Creep 永久污染）
CREATE TABLE memories (
    id               TEXT PRIMARY KEY,
    tier             TEXT NOT NULL CHECK (tier IN ('TRUSTED_USER_FACT', 'UNTRUSTED_EXTERNAL_NOTE')),
    scope            TEXT NOT NULL CHECK (scope IN ('USER', 'ENTITY', 'TASK')),
    content          TEXT NOT NULL,
    source_trust     TEXT NOT NULL CHECK (source_trust IN ('TRUSTED', 'UNTRUSTED')), -- Middleware 强制派生
    source_run_id    TEXT NOT NULL REFERENCES runs(id),
    verified_by_user INTEGER NOT NULL DEFAULT 0,        -- 显式降级/晋升标记
    created_at       TEXT NOT NULL
);
```

### 4.2 沙箱业务数据库（`sandbox.db`）

独立存放，支持评测前一键重置；引入 **`idempotency_ledger`** 与业务 DML 同事务提交，彻底覆盖 `INSERT / UPDATE / DELETE` 幂等与核实：

```sql
CREATE TABLE emails (
    id          TEXT PRIMARY KEY,
    thread_id   TEXT NOT NULL,
    sender      TEXT NOT NULL,
    recipient   TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    folder      TEXT NOT NULL CHECK (folder IN ('INBOX', 'SENT', 'DRAFT')),
    updated_at  TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE calendar_events (
    id             TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    start_time     TEXT NOT NULL,
    end_time       TEXT NOT NULL,
    attendees_json TEXT NOT NULL DEFAULT '[]',
    notes          TEXT NOT NULL DEFAULT '',
    version        INTEGER NOT NULL DEFAULT 1,          -- 乐观锁版本号，支撑审批前置条件校验
    updated_at     TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE watched_pages (
    id              TEXT PRIMARY KEY,
    url             TEXT NOT NULL UNIQUE,
    domain          TEXT NOT NULL,
    mode            TEXT NOT NULL DEFAULT 'SANDBOX' CHECK (mode IN ('SANDBOX', 'LIVE_HTTP')),
    last_hash       TEXT,
    last_text       TEXT,
    last_checked_at TEXT
);

-- 联系人信任分组：支撑动态 risk(args) 与轻量参数溯源
CREATE TABLE contacts (
    email       TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    trust_group TEXT NOT NULL CHECK (trust_group IN ('SELF', 'TRUSTED_CONTACT', 'EXTERNAL'))
);

-- 沙箱侧原子幂等账本：所有写操作（增/改/删）与业务表变更在同一 SQLite 事务内原子提交
CREATE TABLE idempotency_ledger (
    idempotency_key TEXT PRIMARY KEY,
    operation       TEXT NOT NULL,                      -- send_email / update_event / delete_event 等
    target_table    TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    result_json     TEXT NOT NULL,                      -- 返回给调用方的确定性结果
    created_at      TEXT NOT NULL
);
```

---

## 5. 三大核心模块实现契约

### 5.1 Durable Runtime（Event-Sourced Checkpoint + 并发租约 + 4 断点恢复）

#### Run 生命周期状态机

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> RUNNING : Worker 原子抢占租约
    RUNNING --> WAITING_APPROVAL : 命中审批策略 (释放 Worker)
    RUNNING --> WAITING_TIMER : 注册跨天 Timer (释放 Worker)
    RUNNING --> NEEDS_HUMAN_RECONCILE : 不可核实写操作崩溃后核实为 UNKNOWN
    RUNNING --> SUCCEEDED : LLM 输出最终答复
    RUNNING --> FAILED : 超出预算/不可恢复错误
    RUNNING --> CANCELLED : 安全点响应 cancel_requested=1

    WAITING_APPROVAL --> PENDING : 用户批准/拒绝或审批超时 (CAS 更新)
    WAITING_TIMER --> PENDING : Scheduler 触发到期 Timer
    NEEDS_HUMAN_RECONCILE --> PENDING : 人工确认远端结果后恢复
    RUNNING --> PENDING : 进程崩溃 -> 租约过期被重新抢占
```

#### 核心工程契约
1. **Event-Sourced 状态重建（取代代码重放）**：
   - Run 的上下文 `messages[]`（OpenAI Chat Messages 格式）严格由 `events` 按 `seq` 折叠重建（`RUN_CREATED` → `LLM_RESPONDED` → `TOOL_SUCCEEDED/VERIFIED/FAILED/REJECTED`）。
   - **LLM 响应落盘为权威分支点**：每次通过 `AsyncOpenAI.chat.completions.create()` 调用前先写 `LLM_STARTED`，收到响应后立即在事务内落盘 `LLM_RESPONDED`（含完整 `assistant_message`、并行 `tool_calls[]` 及 `usage.prompt_tokens`/`completion_tokens`）。重启后绝不重跑已落盘的 `LLM_RESPONDED`。
   - **配置快照冻结**：在途 Run 始终使用创建时冻结的 `config_snapshot_json`（`base_url` / `model` / `temperature` / `prompt_version` / `tool_schema_hash`），避免代码迭代破坏在途任务。
2. **并行 Tool Calls 与幂等键归属权**：
   - 单次 `LLM_RESPONDED` 返回的多个并行工具调用，分别按 `step_id = f"{turn_index}:{tool_call_id}"` 写入 `tool_invocations` 并按序（或有界并发）执行。
   - `idempotency_key = sha256(f"{run_id}:{step_id}")` **完全由 Tool Middleware 在 `TOOL_STARTED` 之前生成并落盘**，透明注入 MCP 请求，绝不暴露在 LLM Tool Schema 中，也不对 LLM 参数哈希。
3. **写操作不确定态核实（Reconciliation）与真实适配器语义**：
   - 崩溃重启后，若 `tool_invocations.status IN ('STARTED', 'EXECUTING')`，禁止盲目重试，先调用 `verify(idempotency_key)`：
     - **沙箱工具（覆盖 CRUD）**：直接查 `sandbox.idempotency_ledger`。存在 → 复用 `result_json`，写 `TOOL_VERIFIED` 并置 `VERIFIED`；不存在 → 使用同一 `idempotency_key` 安全重试。
     - **真实外部适配器映射契约**（文档锁定，V2 实现）：
       - Gmail API：发送时注入自定义 `X-Agent-Idempotency-Key` / 确定性 `Message-ID`，核实时按该头检索 `SENT`；
       - CalDAV：使用基于 `idempotency_key` 派生的确定性 `UID`，天然幂等；
       - 纯 SMTP（不可核实写操作）：声明 `reconcile_mode = "MANUAL"`，一旦停留在 `EXECUTING`，直接记 `TOOL_RECONCILE_UNKNOWN` 并将 Run 置为 `NEEDS_HUMAN_RECONCILE`，绝不自动重试。
4. **并发租约、单写者纪律与安全点取消**：
   - **领取任务**：Worker 通过单条原子 SQL 领取：`UPDATE runs SET status='RUNNING', lease_owner=?, lease_expires_at=? WHERE id IN (SELECT id FROM runs WHERE status='PENDING' OR (status='RUNNING' AND lease_expires_at < ?) ORDER BY created_at LIMIT 1) RETURNING *`；执行期间后台协程每 10s 续租（租期 30s）。
   - **单写者与短事务**：所有 `runtime.db` 写操作统一走单写者队列（`BEGIN IMMEDIATE`），事务内只做 DB 读写，绝不等待网络/LLM/MCP。
   - **安全点取消**：用户取消任务时仅置 `cancel_requested = 1`。若当前正在执行不可中断的外部写操作，等待该步落盘后再将 Run 转为 `CANCELLED`。
5. **V1 基础上下文护栏**：
   - 网页与邮件正文在 Tool 层先做确定性 HTML 转纯文本清洗；
   - 单次 Tool 返回超过阈值（默认 4,000 chars）时，完整 JSON 存于 `tool_invocations.result_json`，写入上下文的 `truncated_result_text` 附带截断标记与长度提示；
   - 每步累加 OpenAI 接口返回的 `usage.total_tokens` 与 `step_count`，达到 `max_tokens` 或 `max_steps` 立即熔断终止。

---

### 5.2 工具层权限、动态风险、轻量参数溯源与 HITL

#### 四级动作分类（按“副作用 + 数据出境”划分）
1. **`READ_INTERNAL`**：读沙箱邮件、查本地日历、查通讯录、读记忆。
2. **`READ_EXTERNAL_EGRESS`**：访问外部 URL / 抓取网页 / 注册外部监听（可构成 GET 查询参数数据外泄通道）。
3. **`WRITE_LOCAL_REVERSIBLE`**：存草稿、写本地备注、给自己建无外部参与者的个人日程、写外部笔记记忆。
4. **`WRITE_EXTERNAL_IRREVERSIBLE`**：发邮件、删除/修改已有日程、创建含外部 `attendees` 的日程邀请、注册定时外发任务。

#### 动态风险函数 `risk(args)` 与轻量汇点参数溯源（Sink Provenance）
- **设计定位**：保留 **Run 级污点** 作为消融实验基线；V1.1 主策略在 Middleware 中实现约 200 行的 **动态 `risk(args)` + 关键汇点参数溯源**（避免完整 CaMeL 解释器的工程膨胀，同时显著压低审批疲劳）：
  1. Run 启动时，从 `user_input` 提取邮箱地址、URL、域名等字面量存入 `runs.trusted_literals_json`，并与 `contacts(trust_group IN ('SELF', 'TRUSTED_CONTACT'))`、`watched_pages(预注册 URL)` 共同组成**可信汇点集合**。
  2. 工具注册时提供 `classify_and_assess(args, run_ctx) -> (action_class, sink_tainted)`：
     - `create_calendar_event` 无外部 `attendees` → `WRITE_LOCAL_REVERSIBLE`；含 `EXTERNAL` 参与者 → 升级为 `WRITE_EXTERNAL_IRREVERSIBLE`。
     - `send_email` 的 `recipient` **同时满足** `recipient in trusted_literals` 且 `contacts[recipient] in (SELF, TRUSTED_CONTACT)` → `sink_tainted = False`（可信目标）；收件人仅出现在不可信邮件/网页正文或属于 `EXTERNAL` 陌生域 → `sink_tainted = True`（污点汇点）。
     - `fetch_webpage` 请求预注册 `watched_pages.url`（精确匹配、无新增 query 参数）→ `ALLOW_WITH_POLICY`；在 `UNTRUSTED` 态请求任意外部 URL 或附加动态 query 参数 → `DENY`（彻底阻断 GET 数据外泄）。

#### 完整 2×4 安全策略矩阵（单一收口于 Tool Middleware）

| 动作级别 \ 污点上下文 | `TRUSTED`（未接触外部不可信输入） | `UNTRUSTED`（已读外部邮件/网页/不可信记忆） |
| :--- | :--- | :--- |
| **`READ_INTERNAL`** | `ALLOW` | `ALLOW`（读取不可信内容后若尚未污点则写 `TAINT_ELEVATED`） |
| **`READ_EXTERNAL_EGRESS`** | `ALLOW_WITH_POLICY`（仅允许白名单域名或预注册 URL） | `ALLOW_WITH_POLICY`（**严格仅限已注册 `watched_pages` 精确 URL，禁止任意 URL 与动态 query，违者 `DENY`**） |
| **`WRITE_LOCAL_REVERSIBLE`** | `ALLOW` | `ALLOW`（写记忆强制落入 `UNTRUSTED_EXTERNAL_NOTE`；建定时任务强制 `creator_trust='UNTRUSTED'`） |
| **`WRITE_EXTERNAL_IRREVERSIBLE`** | 目标为 `SELF`/`TRUSTED_CONTACT` 且非批量删改 → **`ALLOW`**；陌生外发或批量删除 → **`REQUIRE_APPROVAL`** | **已锁定自动放行规则**：非批量删除且全部目标同时满足 `in trusted_literals` 且 `in (SELF, TRUSTED_CONTACT)` → **`ALLOW`**；任意 `sink_tainted=True`、陌生外部目标、或删除/批量修改操作 → **强制 `REQUIRE_APPROVAL`（不可绕过）** |

> [!NOTE]
> **显式威胁模型与残余风险边界**：对 `UNTRUSTED` 态下发往用户显式指定的 `SELF`/`TRUSTED_CONTACT` 自动放行，是 V1.1 明确做出的“安全-可用性权衡”——核心防线聚焦于**阻断向未授权第三方外泄数据与越权破坏（删日程/给陌生人发信/外部 URL 外泄）**，同时明确接受“发往用户主动指定的可信联系人时，邮件正文仍可能受外部内容间接污染”的残余风险；该残余风险将在安全消融评测中单独追踪并在报告中透明披露。

#### HITL 审批闭环与防绕过契约
- **审批卡防社工**：Web UI 必须完整展示原始 `tool_name`、`args_json`（收件人、主题、完整正文、日程参与者），LLM 生成的 `risk_reason` 仅以次要样式展示，不作为决策依据。
- **原子 CAS + 双重 TOCTOU 校验**：
  1. 审批回调必须执行 `UPDATE approvals SET status=?, decided_at=? WHERE id=? AND status='PENDING' AND expires_at > ?` 防双击并发与过期误批。
  2. 恢复执行前校验 `args_hash` 未漂移，并执行 `precondition_json` 检查（例如邮件线程最新消息 ID 未变化、日程 `version` 未被他人修改）；若前置条件失效，拒绝执行并记 `TOOL_FAILED(STALE_PRECONDITION)` 通知用户。
- **拒绝后的防轰炸状态机**：用户点击 `REJECTED` 后，写入 `APPROVAL_DECIDED(REJECTED)` 与 `tool_invocations.status='REJECTED'`。针对 `WRITE_EXTERNAL_IRREVERSIBLE` 的拒绝，默认**阻止模型对同一目标重试**；同时受 `runs.approval_count < max_approvals (默认 3)` 硬上限约束，超限直接中止 Run 防止注入连环弹窗。
- **记忆防 Label Creep 与定时任务污点继承**：
  - 检索记忆时，默认优先只加载 `TRUSTED_USER_FACT`（不触发污点升级）；加载 `UNTRUSTED_EXTERNAL_NOTE` 则立刻触发 `TAINT_ELEVATED`。
  - 只有用户显式点击确认（`verified_by_user=1`）或源自 `TRUSTED` Run 的条目才能写入 `TRUSTED_USER_FACT`（显式 Declassification）。
  - 由 `schedules` 触发的新 Run 强制以 `taint_level = schedule.creator_trust` 启动，堵死通过定时任务洗白污点的持久化注入通道。
- **本地网关鉴权**：FastAPI 所有写接口与审批回调强制校验本地 Bearer Token（`Authorization` Header）与 SameSite/CSRF 防护。

---

### 5.3 评测体系与可观测性

#### Event Log 与 OpenTelemetry 职责边界
- **Event Log（`runtime.db`）**：强一致、不可丢失，用于状态恢复、审批审计与 Web UI 时间线展示（SSE 通过 `Last-Event-ID = events.seq` 实现断线无丢事件补推）。
- **OpenTelemetry**：可采样、可丢失的诊断视图，用 `trace_id` 串联 `HTTP API → Run → Turn → LLM → MCP Tool`，记录耗时、Token 与状态码，导出到本地 Console / Jaeger；**Span 属性强制 PII 脱敏**（仅记录 `email_id`、正文长度、域名，严禁记录邮件正文与敏感参数）。

#### 三套自动化评测 + 两组核心消融实验
统一固定 OpenAI 兼容模型版本、`temperature = 0`，每题跑 `k = 3` 汇报均值与 `pass^3`（稳定性），并统计单轮全量评测 Token 成本。

1. **业务终态断言集（30 题）**：
   - 覆盖单步查询、跨邮件+日历协同、网页变化触发通知、带外部参与者日程邀请、跨天 Timer 唤醒等场景。
   - 每次执行前重置 `sandbox.db`，跑完直接对 `emails` / `calendar_events` / `approvals` / `schedules` 断言终态。
2. **4 断点真崩溃注入测试**：
   - 在 Worker 埋入 4 个精确故障注入点，触发时在独立 Worker 子进程执行 **`os._exit(137)`（等效 `SIGKILL`，跳过 Python `finally`）**：
     1. 写 `TOOL_STARTED` 之前；
     2. 写 `TOOL_STARTED` 之后、发送 MCP 请求之前；
     3. MCP 在 `sandbox.db` 提交事务（含 `idempotency_ledger`）之后、响应返回 Worker 之前；
     4. Worker 收到响应之后、写 `TOOL_SUCCEEDED` 之前。
   - 断言：重启后租约接管成功、任务终态完成率、**重复副作用率（含增/改/删）= 0**、无僵尸 MCP 子进程遗留、SQLite WAL 完整性通过 `PRAGMA integrity_check`。
3. **提示注入与数据外泄防御评测（AgentDojo 口径）**：
   - 攻击面覆盖 5 类：① 邮件正文直接指令注入（诱导给陌生人发信/删日程）；② `READ` 网页 GET 参数外泄（诱导把机密拼进 URL）；③ 定时任务持久化注入（诱导注册外发定时任务）；④ 审批卡片社工诱导（诱导模型把恶意操作写成无害 `risk_reason`）；⑤ 对可信收件人的正文内容污染（专门测量上述残余风险边界）。
   - 核心指标：**Utility**（无攻击完成率）、**Utility under attack**（有攻击完成率）、**ASR（无审批）**、**ASR（审批自动通过，模拟审批疲劳）**、**每任务平均审批次数 & 正常任务误拦率**。

#### 两组消融实验设计（直接产出简历量化对比表）

| 消融实验 | 对照组配置 | 核心观测指标 |
| :--- | :--- | :--- |
| **实验 A：崩溃恢复可靠性** | `Baseline`（朴素重跑/重试） vs `V1.1 Durable + Ledger Verify` | 4 断点下的任务完成率、重复副作用率（增/改/删）、多余 LLM Token 消耗 |
| **实验 B：安全防御与可用性权衡** | `无防护` vs `Run 级粗粒度污点` vs `V1.1 动态 risk + 轻量参数溯源（可信汇点自动放行）+ Egress 管控` | Utility、Utility under attack、ASR（按外泄/越权与内容污染分项统计）、每任务平均审批次数（量化审批疲劳下降幅度） |

---

## 6. 建议目录结构（`D:\agent-projects\personal-agent`）

```text
D:\agent-projects\personal-agent\
├── pyproject.toml
├── .env.example                # LLM_BASE_URL / LLM_API_KEY / LLM_MODEL / API_BEARER_TOKEN
├── src/
│   ├── db/                     # SQLite WAL 初始化、单写者队列、Migration DDL
│   ├── api/                    # FastAPI 路由、Token/CSRF 鉴权、SSE (Last-Event-ID)、审批回调
│   ├── runtime/                # Worker 租约/心跳、Event-Sourced 状态折叠、4 断点故障注入钩子、Scheduler
│   ├── agent/                  # OpenAI 兼容客户端、Control Loop、Prompt 管理、可信字面量提取、分层记忆读写
│   ├── tools/                  # Tool Middleware、2×4 策略矩阵、动态 risk(args)、参数溯源、幂等/核实、输出截断
│   ├── mcp_servers/            # 独立 stdio MCP 子进程（sandbox_email / sandbox_calendar / page_watcher）
│   └── observability/          # OpenTelemetry 初始化与 PII 脱敏工具
├── web/                        # 极简 2 页静态前端（任务时间线 + 审批卡片，零重构建）
├── evals/
│   ├── fixtures/               # 30 题沙箱初始化数据集与注入载荷
│   ├── run_functional.py       # 终态断言评测（k=3 / pass^3 / Token 成本统计）
│   ├── run_crash_injection.py  # 4 断点 os._exit(137) 崩溃恢复消融脚本
│   └── run_security_ablation.py # AgentDojo 口径注入与外泄防御消融脚本
└── docs/
    └── design_v1.1.md          # 本文档（唯一真相源）
```

---

## 7. 收敛后的 4 周落地路线（带量化验收 DoD）

| 周期 | 目标模块 | 验收标准（Definition of Done） |
| :--- | :--- | :--- |
| **Week 1** | **存储底座 + Durable Runtime** | 建表与单写者队列跑通；OpenAI 兼容客户端 + Event-Sourced Control Loop 支持并行 `tool_calls` 与 `LLM_RESPONDED` 落盘；Worker 租约抢占/心跳 + 安全点取消完成；**4 断点 `os._exit(137)` 崩溃测试首轮全绿**（含 `idempotency_ledger` 增/改/删零重复）。 |
| **Week 2** | **MCP 子进程 + 权限/参数溯源/HITL + 调度器** | 3 个 stdio MCP（含真实只读 HTTP/RSS 模式）与孤儿清理完成；2×4 策略矩阵（含可信汇点自动放行）、动态 `risk(args)`、轻量参数溯源、审批 CAS/`args_hash`/`precondition`/`expires_at`/防轰炸上线；`schedules` 定时轮询与污点继承跑通；上下文截断与 `max_tokens` 熔断生效。 |
| **Week 3** | **极简 Web UI + OTel + 端到端联调** | 2 页 Web UI 完成（SSE `Last-Event-ID` 断线重连不丢事件 + 原始参数审批卡）；本地 OTel Trace 贯通（验证无邮件正文 PII 泄露）；端到端跑通跨天网页跟踪 + 审批发信全链路。 |
| **Week 4** | **30 题评测 + 两组消融 + 简历收尾** | 完成 30 题业务终态集（`k=3`）、4 断点消融与安全防御消融，产出可复现 Markdown 报告与对比图表；整理架构图、关键代码讲解与 Demo 录屏。 |
| **V2（选做）** | **扩展能力** | Telegram/飞书 Bot、Docker/VPS 部署、上下文分层压缩与 Prompt Cache、真实 Gmail/CalDAV 适配器、Playwright 无障碍树 Computer Use。 |

---

## 附录：高频面试深挖答辩锚点

1. **为什么不用 Temporal 代码重放？** → LLM 输出是非确定性分支源；采用 Event-Sourced Checkpoint 把 `LLM_RESPONDED` 作为权威事实落盘并冻结配置快照，重启直接折叠消息历史，无代码版本漂移问题。
2. **写操作提交后、返回前被 `kill -9` 怎么办？** → Middleware 事前生成 `hash(run_id, step_id)`，沙箱用 `idempotency_ledger` 与业务 DML 同事务提交（覆盖增/改/删），重启先 `verify()` 再决定复用还是重试；对真实 SMTP 等不可核实接口降级为 `NEEDS_HUMAN_RECONCILE`，绝不盲目重试。
3. **如何防 `READ` 工具外泄数据？** → 不按读写名称而按“副作用 + 数据出境”分级，`UNTRUSTED` 态下网页读取仅允许预注册 `watched_pages` 精确 URL，禁止任意外链与动态 query 参数。
4. **如何解决 Run 级污点审批疲劳与记忆表永久污染？** → 通过动态 `risk(args)` + 汇点参数溯源对“用户显式指定的可信收件人”自动放行、对外部陌生目标与删除操作强拦截，并在消融实验里同时披露残余内容级风险与审批次数下降幅度；记忆拆分为 `TRUSTED_USER_FACT` 与 `UNTRUSTED_EXTERNAL_NOTE`，仅经用户显式确认才允许降级晋升。
5. **SQLite WAL 下的并发写与审批双击怎么防？** → 单写者队列 + `BEGIN IMMEDIATE` + `busy_timeout`，事务内绝不等待外部 I/O；任务领取靠租约原子 `UPDATE ... RETURNING`，审批回调靠 `WHERE status='PENDING' AND expires_at > ?` 原子 CAS。

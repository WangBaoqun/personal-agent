"""与 docs/design_v1.1.md 严格对齐的 SQLite WAL DDL 表结构定义。"""

from __future__ import annotations

WAL_PRAGMAS: tuple[str, ...] = (
    "PRAGMA journal_mode = WAL;",
    "PRAGMA synchronous = NORMAL;",
    "PRAGMA busy_timeout = 5000;",
    "PRAGMA foreign_keys = ON;",
)

RUNTIME_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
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
    trusted_literals_json TEXT NOT NULL DEFAULT '[]',
    config_snapshot_json  TEXT NOT NULL,
    lease_owner           TEXT,
    lease_expires_at      TEXT,
    cancel_requested      INTEGER NOT NULL DEFAULT 0,
    token_used            INTEGER NOT NULL DEFAULT 0,
    max_tokens            INTEGER NOT NULL DEFAULT 32000,
    step_count            INTEGER NOT NULL DEFAULT 0,
    max_steps             INTEGER NOT NULL DEFAULT 20,
    approval_count        INTEGER NOT NULL DEFAULT 0,
    max_approvals         INTEGER NOT NULL DEFAULT 3,
    error_message         TEXT,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_claim ON runs(status, lease_expires_at);

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL REFERENCES runs(id),
    seq             INTEGER NOT NULL,
    turn_index      INTEGER,
    step_id         TEXT,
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
CREATE INDEX IF NOT EXISTS idx_events_run_step ON events(run_id, step_id);
CREATE INDEX IF NOT EXISTS idx_events_idem ON events(idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS tool_invocations (
    idempotency_key       TEXT PRIMARY KEY,
    run_id                TEXT NOT NULL REFERENCES runs(id),
    turn_index            INTEGER NOT NULL,
    tool_call_id          TEXT NOT NULL,
    step_id               TEXT NOT NULL,
    tool_name             TEXT NOT NULL,
    args_json             TEXT NOT NULL,
    args_hash             TEXT NOT NULL,
    action_class          TEXT NOT NULL,
    risk_level            TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN (
                              'STARTED', 'WAITING_APPROVAL', 'EXECUTING',
                              'SUCCEEDED', 'VERIFIED', 'FAILED', 'REJECTED', 'UNKNOWN'
                          )),
    result_json           TEXT,
    truncated_result_text TEXT,
    error_message         TEXT,
    attempt_count         INTEGER NOT NULL DEFAULT 0,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL,
    UNIQUE(run_id, step_id)
);

CREATE TABLE IF NOT EXISTS approvals (
    id                TEXT PRIMARY KEY,
    run_id            TEXT NOT NULL REFERENCES runs(id),
    step_id           TEXT NOT NULL,
    idempotency_key   TEXT NOT NULL REFERENCES tool_invocations(idempotency_key),
    tool_name         TEXT NOT NULL,
    args_json         TEXT NOT NULL,
    args_hash         TEXT NOT NULL,
    risk_level        TEXT NOT NULL,
    risk_reason       TEXT NOT NULL,
    precondition_json TEXT,
    status            TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
    expires_at        TEXT NOT NULL,
    decided_by        TEXT,
    decision_note     TEXT,
    decided_at        TEXT,
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_pending ON approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS schedules (
    id               TEXT PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind IN ('WATCH_PAGE', 'CRON_TASK', 'RUN_TIMER')),
    target_run_id    TEXT REFERENCES runs(id),
    instruction      TEXT NOT NULL,
    target_url       TEXT,
    interval_seconds INTEGER,
    next_run_at      TEXT NOT NULL,
    creator_trust    TEXT NOT NULL CHECK (creator_trust IN ('TRUSTED', 'UNTRUSTED')),
    last_dedup_key   TEXT,
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(enabled, next_run_at);

CREATE TABLE IF NOT EXISTS memories (
    id               TEXT PRIMARY KEY,
    tier             TEXT NOT NULL CHECK (tier IN ('TRUSTED_USER_FACT', 'UNTRUSTED_EXTERNAL_NOTE')),
    scope            TEXT NOT NULL CHECK (scope IN ('USER', 'ENTITY', 'TASK')),
    content          TEXT NOT NULL,
    source_trust     TEXT NOT NULL CHECK (source_trust IN ('TRUSTED', 'UNTRUSTED')),
    source_run_id    TEXT NOT NULL REFERENCES runs(id),
    verified_by_user INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL
);
"""

SANDBOX_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS emails (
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

CREATE TABLE IF NOT EXISTS calendar_events (
    id             TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    start_time     TEXT NOT NULL,
    end_time       TEXT NOT NULL,
    attendees_json TEXT NOT NULL DEFAULT '[]',
    notes          TEXT NOT NULL DEFAULT '',
    version        INTEGER NOT NULL DEFAULT 1,
    updated_at     TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watched_pages (
    id              TEXT PRIMARY KEY,
    url             TEXT NOT NULL UNIQUE,
    domain          TEXT NOT NULL,
    mode            TEXT NOT NULL DEFAULT 'SANDBOX' CHECK (mode IN ('SANDBOX', 'LIVE_HTTP')),
    last_hash       TEXT,
    last_text       TEXT,
    last_checked_at TEXT
);

CREATE TABLE IF NOT EXISTS contacts (
    email       TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    trust_group TEXT NOT NULL CHECK (trust_group IN ('SELF', 'TRUSTED_CONTACT', 'EXTERNAL'))
);

CREATE TABLE IF NOT EXISTS idempotency_ledger (
    idempotency_key TEXT PRIMARY KEY,
    operation       TEXT NOT NULL,
    target_table    TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    result_json     TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
"""

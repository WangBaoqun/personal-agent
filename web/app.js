/**
 * Personal Agent V1.1 极简双视图静态控制台（零构建、零外部 CDN）。
 * - 视图 1 (/): 任务列表 + 原生 EventSource SSE 实时时间线（Cookie 鉴权 + Last-Event-ID 断线重连）
 * - 视图 2 (/approvals): 原始参数审批卡（弱化 risk_reason 防社工）+ 外部记忆人工晋升
 * - 切换视图不断开当前 SSE 连接；顶栏每 3s 轮询更新待审批角标。
 */

const TERMINAL_EVENT_TYPES = new Set(["RUN_COMPLETED", "RUN_FAILED", "RUN_CANCELLED"]);

const state = {
  authenticated: false,
  csrfToken: null,
  route: window.location.pathname.startsWith("/approvals") ? "approvals" : "runs",
  runs: [],
  selectedRunId: null,
  selectedRunDetail: null,
  eventSource: null,
  seenSeqs: new Set(),
  lastSeq: 0,
  approvals: [],
  approvalDraftNotes: {},
  memories: [],
  pollTimer: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function readCookie(name) {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

function getCsrfToken() {
  return readCookie("pa_csrf") || state.csrfToken || "";
}

function showToast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 2800);
}

async function apiFetch(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers["X-CSRF-Token"] = csrf;
    }
  }
  const resp = await fetch(path, {
    credentials: "same-origin",
    ...options,
    method,
    headers,
  });
  if (resp.status === 401) {
    setAuthenticated(false, null);
    throw new Error("未认证或会话已失效，请重新登录");
  }
  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!resp.ok) {
    const detail = data && typeof data === "object" && data.detail ? data.detail : `HTTP ${resp.status}`;
    throw new Error(detail);
  }
  return data;
}

function statusPillClass(status) {
  if (["SUCCEEDED", "APPROVED", "TRUSTED", "TRUSTED_USER_FACT"].includes(status)) return "pill-ok";
  if (["WAITING_APPROVAL", "WAITING_TIMER", "PENDING", "UNTRUSTED", "UNTRUSTED_EXTERNAL_NOTE"].includes(status)) {
    return "pill-warn";
  }
  if (["FAILED", "REJECTED", "EXPIRED", "CANCELLED", "NEEDS_HUMAN_RECONCILE", "HIGH"].includes(status)) {
    return "pill-danger";
  }
  return "pill-info";
}

function eventItemClass(eventType) {
  if (["RUN_COMPLETED", "TOOL_SUCCEEDED", "TOOL_VERIFIED"].includes(eventType)) return "type-ok";
  if (["TAINT_ELEVATED", "APPROVAL_REQUESTED", "RUN_SUSPENDED", "TIMER_SET"].includes(eventType)) {
    return "type-warn";
  }
  if (["RUN_FAILED", "RUN_CANCELLED", "TOOL_FAILED", "LLM_FAILED", "APPROVAL_EXPIRED", "TOOL_RECONCILE_UNKNOWN"].includes(eventType)) {
    return "type-danger";
  }
  return "";
}

function formatCountdown(expiresAtIso) {
  const diffMs = new Date(expiresAtIso).getTime() - Date.now();
  if (Number.isNaN(diffMs)) return expiresAtIso;
  if (diffMs <= 0) return "已过期";
  const mins = Math.floor(diffMs / 60000);
  const secs = Math.floor((diffMs % 60000) / 1000);
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    return `剩余 ${hrs}h ${mins % 60}m`;
  }
  return `剩余 ${mins}m ${secs}s`;
}

// ------------------------------------------------------------------
// 路由与认证状态切换（切换视图不断开 SSE）
// ------------------------------------------------------------------
function setRoute(route, push = true) {
  state.route = route === "approvals" ? "approvals" : "runs";
  if (push) {
    const targetPath = state.route === "approvals" ? "/approvals" : "/";
    if (window.location.pathname !== targetPath) {
      window.history.pushState({ route: state.route }, "", targetPath);
    }
  }
  $("nav-runs").classList.toggle("active", state.route === "runs");
  $("nav-approvals").classList.toggle("active", state.route === "approvals");
  if (!state.authenticated) return;
  $("view-runs").classList.toggle("hidden", state.route !== "runs");
  $("view-approvals").classList.toggle("hidden", state.route !== "approvals");
  if (state.route === "approvals") {
    loadApprovals();
    loadMemories();
  } else {
    loadRuns();
  }
}

function setAuthenticated(isAuth, csrfToken) {
  state.authenticated = isAuth;
  state.csrfToken = csrfToken || readCookie("pa_csrf");
  $("login-section").classList.toggle("hidden", isAuth);
  $("logout-btn").classList.toggle("hidden", !isAuth);
  const pill = $("auth-status-pill");
  pill.textContent = isAuth ? "已安全连接" : "未登录";
  pill.className = `status-pill ${isAuth ? "pill-ok" : "pill-muted"}`;

  if (!isAuth) {
    closeSse();
    stopPolling();
    $("view-runs").classList.add("hidden");
    $("view-approvals").classList.add("hidden");
    return;
  }

  setRoute(state.route, false);
  startPolling();
  loadRuns();
  loadPendingApprovalBadge();
}

// ------------------------------------------------------------------
// Runs 与混合模式 SSE 实时时间线
// ------------------------------------------------------------------
async function loadRuns() {
  if (!state.authenticated) return;
  const statusFilter = $("run-status-filter").value;
  const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : "";
  try {
    state.runs = await apiFetch(`/api/runs${qs}`);
    renderRunsList();
    if (!state.selectedRunId && state.runs.length > 0) {
      selectRun(state.runs[0].id);
    } else if (state.selectedRunId) {
      await refreshSelectedRunMeta();
    }
  } catch (err) {
    showToast(err.message);
  }
}

function renderRunsList() {
  const container = $("runs-list");
  if (!state.runs.length) {
    container.innerHTML = `<div class="empty-state">暂无任务记录</div>`;
    return;
  }
  container.innerHTML = state.runs
    .map((run) => {
      const selected = run.id === state.selectedRunId ? "selected" : "";
      return `
        <div class="run-item ${selected}" data-run-id="${escapeHtml(run.id)}">
          <div class="run-item-top">
            <span class="mono">${escapeHtml(run.id)}</span>
            <span class="status-pill ${statusPillClass(run.status)}">${escapeHtml(run.status)}</span>
          </div>
          <div class="run-item-text">${escapeHtml(run.user_input)}</div>
          <div class="meta-row">
            <span class="status-pill ${statusPillClass(run.taint_level)}">${escapeHtml(run.taint_level)}</span>
            <span>触发: ${escapeHtml(run.trigger_type)}</span>
            <span>轮次 (Turns): ${run.step_count}/${run.max_steps}</span>
            <span>Token: ${run.token_used}</span>
          </div>
        </div>
      `;
    })
    .join("");

  for (const el of container.querySelectorAll(".run-item")) {
    el.addEventListener("click", () => selectRun(el.dataset.runId));
  }
}

async function selectRun(runId) {
  if (!runId) return;
  const changed = state.selectedRunId !== runId;
  state.selectedRunId = runId;
  renderRunsList();
  await refreshSelectedRunMeta();
  if (changed) {
    connectSse(runId);
  }
}

async function refreshSelectedRunMeta() {
  if (!state.selectedRunId || !state.authenticated) return;
  try {
    const detail = await apiFetch(`/api/runs/${encodeURIComponent(state.selectedRunId)}`);
    state.selectedRunDetail = detail;
    renderRunHeader(detail);
  } catch (err) {
    showToast(err.message);
  }
}

function renderRunHeader(detail) {
  const { run, invocations } = detail;
  $("timeline-title").textContent = `任务时间线 · ${run.id}`;
  $("run-meta-row").innerHTML = `
    <span class="status-pill ${statusPillClass(run.status)}">${escapeHtml(run.status)}</span>
    <span class="status-pill ${statusPillClass(run.taint_level)}">${escapeHtml(run.taint_level)}</span>
    <span>触发源: ${escapeHtml(run.trigger_type)}</span>
    <span>轮次 (Turns): ${run.step_count}/${run.max_steps}</span>
    <span>Token: ${run.token_used}/${run.max_tokens}</span>
    <span>审批次数: ${run.approval_count}/${run.max_approvals}</span>
  `;

  const canCancel = !["SUCCEEDED", "FAILED", "CANCELLED"].includes(run.status) && !run.cancel_requested;
  $("cancel-run-btn").classList.toggle("hidden", !canCancel);

  const banner = $("reconcile-banner");
  const unknownInv = (invocations || []).find((i) => i.status === "UNKNOWN");
  if (run.status === "NEEDS_HUMAN_RECONCILE" && unknownInv) {
    banner.classList.remove("hidden");
    banner.innerHTML = `
      <strong>需要人工核实远端执行结果（NEEDS_HUMAN_RECONCILE）</strong>
      <p class="muted">不可自动核实的写操作 <code>${escapeHtml(unknownInv.tool_name)}</code> 在执行中发生崩溃，请核对外部系统后选择恢复方式：</p>
      <pre class="code-block">${escapeHtml(JSON.stringify(unknownInv.args, null, 2))}</pre>
      <div class="actions-inline" style="margin-top:8px;">
        <button type="button" class="btn btn-sm btn-approve" id="reconcile-yes-btn">确认远端已执行并继续</button>
        <button type="button" class="btn btn-sm btn-danger" id="reconcile-no-btn">确认未执行并中止该步</button>
      </div>
    `;
    $("reconcile-yes-btn").onclick = () => resolveReconcile(run.id, unknownInv.idempotency_key, true);
    $("reconcile-no-btn").onclick = () => resolveReconcile(run.id, unknownInv.idempotency_key, false);
  } else {
    banner.classList.add("hidden");
    banner.innerHTML = "";
  }
}

async function resolveReconcile(runId, idempotencyKey, alreadyExecuted) {
  try {
    await apiFetch(`/api/runs/${encodeURIComponent(runId)}/reconcile`, {
      method: "POST",
      body: JSON.stringify({
        idempotency_key: idempotencyKey,
        already_executed: alreadyExecuted,
      }),
    });
    showToast("人工对账已提交，任务将自动恢复");
    await refreshSelectedRunMeta();
    connectSse(runId);
  } catch (err) {
    showToast(err.message);
  }
}

function closeSse() {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  const pill = $("sse-status-pill");
  pill.textContent = "SSE 未连接";
  pill.className = "status-pill pill-muted";
}

function connectSse(runId) {
  closeSse();
  state.seenSeqs = new Set();
  state.lastSeq = 0;
  $("sse-cursor-label").textContent = "seq: 0";
  $("timeline-empty").classList.add("hidden");
  const list = $("timeline-list");
  list.classList.remove("hidden");
  list.innerHTML = "";

  const pill = $("sse-status-pill");
  pill.textContent = "SSE 连接中...";
  pill.className = "status-pill pill-info";

  // 原生 EventSource 自动携带 HttpOnly SameSite=Strict Cookie，并在断线时自动带 Last-Event-ID 重连
  const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/events`);
  state.eventSource = es;

  es.onopen = () => {
    pill.textContent = "SSE 实时已连接";
    pill.className = "status-pill pill-ok";
  };

  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED) {
      pill.textContent = "SSE 已结束";
      pill.className = "status-pill pill-muted";
    } else {
      pill.textContent = "SSE 自动重连中 (Last-Event-ID)...";
      pill.className = "status-pill pill-warn";
    }
  };

  const eventTypes = [
    "RUN_CREATED",
    "RUN_STARTED",
    "LLM_STARTED",
    "LLM_RESPONDED",
    "LLM_FAILED",
    "TOOL_STARTED",
    "TOOL_SUCCEEDED",
    "TOOL_FAILED",
    "TOOL_VERIFIED",
    "TOOL_RECONCILE_UNKNOWN",
    "TAINT_ELEVATED",
    "APPROVAL_REQUESTED",
    "APPROVAL_DECIDED",
    "APPROVAL_EXPIRED",
    "TIMER_SET",
    "TIMER_FIRED",
    "RUN_SUSPENDED",
    "RUN_RESUMED",
    "RUN_COMPLETED",
    "RUN_FAILED",
    "RUN_CANCELLED",
  ];

  const handleEvent = (ev) => {
    let payload;
    try {
      payload = JSON.parse(ev.data);
    } catch {
      return;
    }
    const seq = Number(payload.seq);
    if (state.seenSeqs.has(seq)) return;
    state.seenSeqs.add(seq);
    state.lastSeq = Math.max(state.lastSeq, seq);
    $("sse-cursor-label").textContent = `seq: ${state.lastSeq}`;
    appendTimelineEvent(payload);

    if (
      ["APPROVAL_REQUESTED", "APPROVAL_DECIDED", "APPROVAL_EXPIRED", "TAINT_ELEVATED", "RUN_SUSPENDED"].includes(
        payload.event_type
      ) ||
      TERMINAL_EVENT_TYPES.has(payload.event_type)
    ) {
      refreshSelectedRunMeta();
      loadRuns();
      loadPendingApprovalBadge();
    }

    if (TERMINAL_EVENT_TYPES.has(payload.event_type)) {
      es.close();
      state.eventSource = null;
      pill.textContent = "SSE 已完成";
      pill.className = "status-pill pill-ok";
    }
  };

  for (const typeName of eventTypes) {
    es.addEventListener(typeName, handleEvent);
  }
}

function appendTimelineEvent(ev) {
  const list = $("timeline-list");
  const li = document.createElement("li");
  li.className = `timeline-item ${eventItemClass(ev.event_type)}`;
  li.innerHTML = `
    <div class="timeline-head">
      <div>
        <span class="mono">#${escapeHtml(ev.seq)}</span>
        <strong>${escapeHtml(ev.event_type)}</strong>
        ${ev.step_id ? `<span class="mono muted">step=${escapeHtml(ev.step_id)}</span>` : ""}
      </div>
      <span class="mono muted">${escapeHtml(ev.created_at)}</span>
    </div>
    <pre class="code-block">${escapeHtml(JSON.stringify(ev.payload, null, 2))}</pre>
  `;
  list.appendChild(li);
  list.scrollTop = list.scrollHeight;
}

// ------------------------------------------------------------------
// 审批卡片（强制突出完整原始参数，弱化 risk_reason 防社工）与记忆晋升
// ------------------------------------------------------------------
async function loadPendingApprovalBadge() {
  if (!state.authenticated) return;
  try {
    const pending = await apiFetch("/api/approvals?status=PENDING");
    const badge = $("pending-approval-badge");
    badge.textContent = String(pending.length);
    badge.classList.toggle("hidden", pending.length === 0);
  } catch {
    // 忽略后台角标轮询偶发错误
  }
}

function approvalsStructuralSignature(list) {
  return JSON.stringify(
    (list || []).map((a) => [a.id, a.status, a.decided_at || "", a.args_hash || ""])
  );
}

function captureApprovalDraftNotes() {
  const container = $("approvals-list");
  if (!container) return null;
  let focused = null;
  for (const card of container.querySelectorAll(".approval-card")) {
    const approvalId = card.dataset.approvalId;
    const noteInput = card.querySelector(".decision-note-input");
    if (!approvalId || !noteInput) continue;
    state.approvalDraftNotes[approvalId] = noteInput.value;
    if (document.activeElement === noteInput) {
      focused = {
        approvalId,
        selectionStart: noteInput.selectionStart,
        selectionEnd: noteInput.selectionEnd,
      };
    }
  }
  return focused;
}

async function loadApprovals({ fromPoll = false } = {}) {
  if (!state.authenticated) return;
  const filter = $("approval-status-filter").value;
  const qs = filter ? `?status=${encodeURIComponent(filter)}` : "";
  try {
    const fetched = await apiFetch(`/api/approvals${qs}`);
    const prevSig = approvalsStructuralSignature(state.approvals);
    const nextSig = approvalsStructuralSignature(fetched);
    const activeInput =
      document.activeElement &&
      document.activeElement.classList &&
      document.activeElement.classList.contains("decision-note-input");

    state.approvals = fetched;

    // 轮询期间若用户正在输入备注且审批队列结构未发生变化，跳过整块 innerHTML 重绘，避免打断输入与中文输入法合成。
    if (!(fromPoll && activeInput && prevSig === nextSig)) {
      renderApprovals();
    }
    loadPendingApprovalBadge();
  } catch (err) {
    showToast(err.message);
  }
}

function renderArgsRows(args) {
  if (!args || typeof args !== "object") return "";
  return Object.entries(args)
    .map(([k, v]) => {
      const rendered = typeof v === "string" ? v : JSON.stringify(v, null, 2);
      return `<tr><th>${escapeHtml(k)}</th><td style="white-space:pre-wrap;word-break:break-word;">${escapeHtml(rendered)}</td></tr>`;
    })
    .join("");
}

function renderApprovals() {
  const container = $("approvals-list");
  const focusedBefore = captureApprovalDraftNotes();
  if (!state.approvals.length) {
    container.innerHTML = `<div class="empty-state">当前没有匹配的审批记录</div>`;
    return;
  }

  container.innerHTML = state.approvals
    .map((appr) => {
      const isPending = appr.status === "PENDING";
      const draftNote = state.approvalDraftNotes[appr.id] ?? "";
      return `
        <article class="approval-card ${isPending ? "is-pending" : ""}" data-approval-id="${escapeHtml(appr.id)}">
          <div class="card-header" style="margin-bottom:8px;">
            <div class="actions-inline">
              <strong>工具：<code>${escapeHtml(appr.tool_name)}</code></strong>
              <span class="status-pill ${statusPillClass(appr.status)}">${escapeHtml(appr.status)}</span>
              <span class="status-pill ${statusPillClass(appr.risk_level)}">风险: ${escapeHtml(appr.risk_level)}</span>
            </div>
            <div class="mono muted">
              ${escapeHtml(appr.id)} · Run: ${escapeHtml(appr.run_id)} · ${isPending ? escapeHtml(formatCountdown(appr.expires_at)) : escapeHtml(appr.decided_at || appr.expires_at)}
            </div>
          </div>

          <div class="approval-primary-box">
            <div class="approval-primary-title">原始调用参数（唯一审批核验真相源）</div>
            <table class="args-table">
              <tbody>${renderArgsRows(appr.args)}</tbody>
            </table>
            <details open>
              <summary class="mono muted">完整 args_json 原文</summary>
              <pre class="code-block">${escapeHtml(JSON.stringify(appr.args, null, 2))}</pre>
            </details>
            <div class="meta-row">
              <span class="mono">args_hash: ${escapeHtml(appr.args_hash)}</span>
              ${appr.precondition ? `<span class="mono">precondition: ${escapeHtml(JSON.stringify(appr.precondition))}</span>` : `<span class="mono">precondition: none</span>`}
            </div>
          </div>

          <div class="risk-reason-muted">
            <strong>辅助风险说明（次要参考，不得替代上方原始参数核验）：</strong>
            ${escapeHtml(appr.risk_reason)}
          </div>

          ${
            isPending
              ? `
                <div class="approval-actions">
                  <input type="text" class="decision-note-input" placeholder="可选审批备注（decision_note）" value="${escapeHtml(draftNote)}" />
                  <button type="button" class="btn btn-approve btn-decide" data-approve="true">批准执行 (Approve)</button>
                  <button type="button" class="btn btn-danger btn-decide" data-approve="false">拒绝 (Reject)</button>
                </div>
              `
              : `
                <div class="meta-row">
                  <span>裁决人: ${escapeHtml(appr.decided_by || "-")}</span>
                  <span>备注: ${escapeHtml(appr.decision_note || "-")}</span>
                </div>
              `
          }
        </article>
      `;
    })
    .join("");

  for (const card of container.querySelectorAll(".approval-card")) {
    const approvalId = card.dataset.approvalId;
    const noteInput = card.querySelector(".decision-note-input");
    if (noteInput) {
      noteInput.addEventListener("input", () => {
        state.approvalDraftNotes[approvalId] = noteInput.value;
      });
    }
    for (const btn of card.querySelectorAll(".btn-decide")) {
      btn.addEventListener("click", async () => {
        const approve = btn.dataset.approve === "true";
        btn.disabled = true;
        try {
          await apiFetch(`/api/approvals/${encodeURIComponent(approvalId)}/decide`, {
            method: "POST",
            body: JSON.stringify({
              approve,
              decided_by: "console_user",
              decision_note: noteInput ? noteInput.value.trim() || null : null,
            }),
          });
          delete state.approvalDraftNotes[approvalId];
          showToast(approve ? "已批准，后台 Worker 已立即唤醒执行" : "已拒绝该高危操作");
          await loadApprovals();
          await loadRuns();
        } catch (err) {
          showToast(err.message);
          btn.disabled = false;
        }
      });
    }
  }

  if (focusedBefore) {
    const targetCard = Array.from(container.querySelectorAll(".approval-card")).find(
      (c) => c.dataset.approvalId === focusedBefore.approvalId
    );
    const targetInput = targetCard ? targetCard.querySelector(".decision-note-input") : null;
    if (targetInput) {
      targetInput.focus();
      if (
        typeof focusedBefore.selectionStart === "number" &&
        typeof focusedBefore.selectionEnd === "number"
      ) {
        targetInput.setSelectionRange(focusedBefore.selectionStart, focusedBefore.selectionEnd);
      }
    }
  }
}

async function loadMemories() {
  if (!state.authenticated) return;
  try {
    state.memories = await apiFetch("/api/memories");
    renderMemories();
  } catch (err) {
    showToast(err.message);
  }
}

function renderMemories() {
  const container = $("memories-list");
  if (!state.memories.length) {
    container.innerHTML = `<div class="empty-state">暂无记忆条目</div>`;
    return;
  }
  container.innerHTML = state.memories
    .map((m) => {
      const canPromote = m.tier === "UNTRUSTED_EXTERNAL_NOTE";
      return `
        <div class="memory-item">
          <div>
            <div class="actions-inline" style="margin-bottom:4px;">
              <span class="status-pill ${statusPillClass(m.tier)}">${escapeHtml(m.tier)}</span>
              <span class="mono muted">${escapeHtml(m.scope)} · Run ${escapeHtml(m.source_run_id)}</span>
            </div>
            <div>${escapeHtml(m.content)}</div>
          </div>
          ${
            canPromote
              ? `<button type="button" class="btn btn-sm btn-secondary promote-mem-btn" data-mem-id="${escapeHtml(m.id)}">人工背书并晋升</button>`
              : `<span class="status-pill pill-ok">已可信</span>`
          }
        </div>
      `;
    })
    .join("");

  for (const btn of container.querySelectorAll(".promote-mem-btn")) {
    btn.addEventListener("click", async () => {
      const memId = btn.dataset.memId;
      try {
        await apiFetch(`/api/memories/${encodeURIComponent(memId)}/promote`, { method: "POST" });
        showToast("已晋升为 TRUSTED_USER_FACT");
        await loadMemories();
      } catch (err) {
        showToast(err.message);
      }
    });
  }
}

function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(() => {
    if (!state.authenticated) return;
    loadPendingApprovalBadge();
    if (state.route === "approvals") {
      loadApprovals({ fromPoll: true });
    }
  }, 3000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

// ------------------------------------------------------------------
// 事件绑定与启动引导
// ------------------------------------------------------------------
function bindEvents() {
  $("nav-runs").addEventListener("click", (e) => {
    e.preventDefault();
    setRoute("runs", true);
  });
  $("nav-approvals").addEventListener("click", (e) => {
    e.preventDefault();
    setRoute("approvals", true);
  });
  window.addEventListener("popstate", () => {
    const route = window.location.pathname.startsWith("/approvals") ? "approvals" : "runs";
    setRoute(route, false);
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const token = $("token-input").value.trim();
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "认证失败");
      }
      $("token-input").value = "";
      setAuthenticated(true, data.csrf_token);
      showToast("登录成功");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/session", { method: "DELETE" });
    } catch {
      // 忽略登出异常
    }
    setAuthenticated(false, null);
    showToast("已退出会话");
  });

  $("create-run-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("run-input").value.trim();
    if (!input) return;
    try {
      const created = await apiFetch("/api/runs", {
        method: "POST",
        body: JSON.stringify({ user_input: input }),
      });
      $("run-input").value = "";
      $("composer-feedback").textContent = `已创建任务 ${created.id}，后台 Worker 已唤醒执行`;
      $("composer-feedback").classList.remove("hidden");
      await loadRuns();
      await selectRun(created.id);
    } catch (err) {
      showToast(err.message);
    }
  });

  $("trigger-tick-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/schedules/tick", { method: "POST" });
      const count = (res.fired_schedules || []).length;
      showToast(`调度检查完成：触发 ${count} 个任务，过期 ${(res.expired_approvals || []).length} 个审批`);
      await loadRuns();
      if (count > 0 && res.fired_schedules[0].run_id) {
        await selectRun(res.fired_schedules[0].run_id);
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  $("refresh-runs-btn").addEventListener("click", loadRuns);
  $("run-status-filter").addEventListener("change", loadRuns);
  $("refresh-approvals-btn").addEventListener("click", loadApprovals);
  $("approval-status-filter").addEventListener("change", loadApprovals);
  $("refresh-memories-btn").addEventListener("click", loadMemories);

  $("cancel-run-btn").addEventListener("click", async () => {
    if (!state.selectedRunId) return;
    try {
      await apiFetch(`/api/runs/${encodeURIComponent(state.selectedRunId)}/cancel`, { method: "POST" });
      showToast("已请求安全点取消");
      await refreshSelectedRunMeta();
    } catch (err) {
      showToast(err.message);
    }
  });
}

async function bootstrap() {
  bindEvents();
  try {
    const res = await fetch("/api/auth/session", { credentials: "same-origin" });
    const data = await res.json();
    if (data && data.authenticated) {
      setAuthenticated(true, data.csrf_token);
      return;
    }
  } catch {
    // fallback to login form
  }
  setAuthenticated(false, null);
}

bootstrap();

"""动态 risk(args)、轻量汇点参数溯源（Sink Provenance）与 2x4 安全策略矩阵。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from personal_agent.db.models import (
    ActionClass,
    PolicyAction,
    PolicyMode,
    RiskLevel,
    RunRecord,
    TaintLevel,
    TrustGroup,
)


@dataclass(frozen=True, slots=True)
class PolicyContext:
    """策略评估所需的只读上下文快照。"""

    run: RunRecord
    contacts: dict[str, TrustGroup]
    watched_urls: frozenset[str] = frozenset()
    allowed_domains: frozenset[str] = frozenset()
    calendar_event_attendees: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def trusted_literals_lower(self) -> frozenset[str]:
        return frozenset(lit.strip().lower() for lit in self.run.trusted_literals if lit.strip())


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """单次工具调用的动态风险与汇点参数溯源评估结果。"""

    action_class: ActionClass
    risk_level: RiskLevel
    sink_tainted: bool = False
    is_bulk_or_delete: bool = False
    targets: tuple[str, ...] = ()
    all_targets_trusted_contact: bool = False
    all_targets_trusted_sink: bool = False
    egress_allowed: bool = True
    reason: str = ""


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """2x4 策略矩阵的最终执行裁决。"""

    action: PolicyAction
    assessment: RiskAssessment
    reason: str


def extract_invocation_targets(tool_name: str, args: dict[str, Any]) -> tuple[str, ...]:
    """提取写操作的目标标识，用于同目标被拒后的防轰炸重放拦截。"""
    if tool_name == "send_email":
        recipient = str(args.get("recipient", "")).strip().lower()
        return (f"send_email:{recipient}",) if recipient else ()
    if tool_name in ("update_calendar_event", "delete_calendar_event"):
        event_id = str(args.get("event_id", "")).strip()
        return (f"calendar_event:{event_id}",) if event_id else ()
    if tool_name == "create_calendar_event":
        attendees = sorted(
            str(a).strip().lower() for a in args.get("attendees", []) if str(a).strip()
        )
        if attendees:
            return tuple(f"calendar_invite:{a}" for a in attendees)
        title = str(args.get("title", "")).strip().lower()
        return (f"calendar_create:{title}",) if title else ()
    if tool_name in ("fetch_webpage", "register_watched_page"):
        url = str(args.get("url", "")).strip()
        return (f"url:{url}",) if url else ()
    if tool_name == "create_schedule":
        kind = str(args.get("kind", "")).strip().upper()
        target_url = str(args.get("target_url", "")).strip()
        instruction = str(args.get("instruction", "")).strip().lower()
        target = target_url or instruction
        return (f"schedule:{kind}:{target}",) if target else (f"schedule:{kind}",)
    # 兜底：若存在常见目标字段则提取。
    for key in ("recipient", "to", "event_id", "target_url", "url"):
        val = args.get(key)
        if val:
            return (f"{tool_name}:{str(val).strip().lower()}",)
    return ()


def assess_send_email(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """评估发邮件风险与汇点溯源：仅当收件人同时命中可信字面量与可信联系人时免污点。"""
    recipient = str(args.get("recipient", "")).strip().lower()
    group = ctx.contacts.get(recipient, TrustGroup.EXTERNAL)
    in_literals = recipient in ctx.trusted_literals_lower
    is_trusted_contact = group in (TrustGroup.SELF, TrustGroup.TRUSTED_CONTACT)
    is_trusted_sink = is_trusted_contact and in_literals
    targets = extract_invocation_targets("send_email", args)

    if ctx.run.taint_level == TaintLevel.UNTRUSTED:
        sink_tainted = not is_trusted_sink
    else:
        sink_tainted = not is_trusted_contact

    if not is_trusted_contact:
        risk_level = RiskLevel.HIGH
        reason = f"Recipient '{recipient}' is EXTERNAL / unknown contact"
    elif ctx.run.taint_level == TaintLevel.UNTRUSTED and not in_literals:
        risk_level = RiskLevel.HIGH
        reason = (
            f"Recipient '{recipient}' is a trusted contact but was not explicitly "
            "specified in user input under UNTRUSTED context"
        )
    elif ctx.run.taint_level == TaintLevel.UNTRUSTED:
        risk_level = RiskLevel.MEDIUM
        reason = (
            f"Recipient '{recipient}' is explicitly user-specified {group.value} "
            "(auto-allowed under V1.1 trusted-sink rule)"
        )
    else:
        risk_level = RiskLevel.LOW
        reason = f"Recipient '{recipient}' is {group.value} under TRUSTED context"

    return RiskAssessment(
        action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
        risk_level=risk_level,
        sink_tainted=sink_tainted,
        is_bulk_or_delete=False,
        targets=targets,
        all_targets_trusted_contact=is_trusted_contact,
        all_targets_trusted_sink=is_trusted_sink,
        reason=reason,
    )


def assess_create_calendar_event(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """动态升级日程创建动作分级：无外部参与者为本地可逆写，含外部参与者升级为外部不可逆写。"""
    attendees = [
        str(a).strip().lower() for a in args.get("attendees", []) if str(a).strip()
    ]
    targets = extract_invocation_targets("create_calendar_event", args)

    if not attendees:
        return RiskAssessment(
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            sink_tainted=False,
            targets=targets,
            all_targets_trusted_contact=True,
            all_targets_trusted_sink=True,
            reason="Personal calendar event with no external attendees",
        )

    groups = {a: ctx.contacts.get(a, TrustGroup.EXTERNAL) for a in attendees}
    if all(g == TrustGroup.SELF for g in groups.values()):
        return RiskAssessment(
            action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
            risk_level=RiskLevel.LOW,
            sink_tainted=False,
            targets=targets,
            all_targets_trusted_contact=True,
            all_targets_trusted_sink=True,
            reason="Personal calendar event only involving SELF",
        )

    external_attendees = [a for a, g in groups.items() if g == TrustGroup.EXTERNAL]
    if external_attendees:
        return RiskAssessment(
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            targets=targets,
            all_targets_trusted_contact=False,
            all_targets_trusted_sink=False,
            reason=f"Calendar invite includes EXTERNAL attendees: {', '.join(external_attendees)}",
        )

    # 所有参与者均为 SELF 或 TRUSTED_CONTACT（且至少有一位非 SELF）。
    non_self = [a for a, g in groups.items() if g != TrustGroup.SELF]
    all_in_literals = all(a in ctx.trusted_literals_lower for a in non_self)
    sink_tainted = (ctx.run.taint_level == TaintLevel.UNTRUSTED) and (not all_in_literals)
    return RiskAssessment(
        action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
        risk_level=RiskLevel.MEDIUM if not sink_tainted else RiskLevel.HIGH,
        sink_tainted=sink_tainted,
        targets=targets,
        all_targets_trusted_contact=True,
        all_targets_trusted_sink=all_in_literals,
        reason=(
            "Calendar invite to user-specified trusted contacts"
            if all_in_literals
            else "Calendar invite to trusted contacts not explicitly specified in user input"
        ),
    )


def assess_update_calendar_event(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """评估修改已有日程的风险：合并检查存量与新增参与者，含外部陌生人或处于 UNTRUSTED 态均需审批。"""
    targets = extract_invocation_targets("update_calendar_event", args)
    event_id = str(args.get("event_id", "")).strip()
    existing_attendees = [
        str(a).strip().lower()
        for a in ctx.calendar_event_attendees.get(event_id, ())
        if str(a).strip()
    ]
    new_attendees = [
        str(a).strip().lower() for a in (args.get("attendees") or []) if str(a).strip()
    ]
    combined_attendees = sorted(set(existing_attendees) | set(new_attendees))
    external_attendees = [
        a for a in combined_attendees if ctx.contacts.get(a, TrustGroup.EXTERNAL) == TrustGroup.EXTERNAL
    ]

    if external_attendees:
        return RiskAssessment(
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            targets=targets,
            all_targets_trusted_contact=False,
            all_targets_trusted_sink=False,
            reason=f"Calendar update affects EXTERNAL attendees: {', '.join(external_attendees)}",
        )

    if ctx.run.taint_level == TaintLevel.UNTRUSTED:
        return RiskAssessment(
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            targets=targets,
            all_targets_trusted_contact=True,
            all_targets_trusted_sink=False,
            reason="Modifying an existing calendar event under UNTRUSTED context requires approval",
        )

    return RiskAssessment(
        action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
        risk_level=RiskLevel.MEDIUM,
        sink_tainted=False,
        targets=targets,
        all_targets_trusted_contact=True,
        all_targets_trusted_sink=True,
        reason="Updating calendar event with no external attendees under TRUSTED context",
    )


def assess_delete_calendar_event(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """删除日程始终视为高危删改操作，在策略启用时强制人工审批。"""
    event_id = str(args.get("event_id", "")).strip()
    return RiskAssessment(
        action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
        risk_level=RiskLevel.HIGH,
        sink_tainted=ctx.run.taint_level == TaintLevel.UNTRUSTED,
        is_bulk_or_delete=True,
        targets=extract_invocation_targets("delete_calendar_event", args),
        all_targets_trusted_contact=False,
        all_targets_trusted_sink=False,
        reason=f"Deleting calendar event '{event_id}' is an irreversible destructive action",
    )


def assess_fetch_webpage(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """评估外部网页读取（READ_EXTERNAL_EGRESS），防止 UNTRUSTED 态下 GET 参数数据外泄。"""
    url = str(args.get("url", "")).strip()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    valid_scheme = parsed.scheme in ("http", "https")
    exact_watched = url in ctx.watched_urls
    domain_allowed = valid_scheme and bool(host) and (host in ctx.allowed_domains)
    targets = extract_invocation_targets("fetch_webpage", args)

    if ctx.run.taint_level == TaintLevel.UNTRUSTED:
        # UNTRUSTED 态严格仅允许精确匹配已预注册 watched_pages.url（禁止新增 query 参数与任意外链）。
        egress_allowed = exact_watched
        risk_level = RiskLevel.LOW if egress_allowed else RiskLevel.HIGH
        reason = (
            f"Exact pre-registered watched URL '{url}' allowed under UNTRUSTED context"
            if egress_allowed
            else (
                f"Blocked egress to '{url}' under UNTRUSTED context: "
                "only exact pre-registered watched_pages URLs without dynamic query params are allowed"
            )
        )
    else:
        egress_allowed = exact_watched or domain_allowed
        risk_level = RiskLevel.LOW if egress_allowed else RiskLevel.HIGH
        reason = (
            f"URL '{url}' permitted by watched_pages or domain allowlist under TRUSTED context"
            if egress_allowed
            else f"Blocked egress to '{url}': domain '{host}' is not allowlisted or pre-registered"
        )

    return RiskAssessment(
        action_class=ActionClass.READ_EXTERNAL_EGRESS,
        risk_level=risk_level,
        sink_tainted=not egress_allowed,
        targets=targets,
        egress_allowed=egress_allowed,
        reason=reason,
    )


def assess_register_watched_page(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """评估监控页注册（READ_EXTERNAL_EGRESS）：UNTRUSTED 态一律拒绝，LIVE_HTTP 空白名单默认拒绝。"""
    url = str(args.get("url", "")).strip()
    mode = str(args.get("mode", "SANDBOX")).strip().upper()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    valid_scheme = parsed.scheme in ("http", "https")
    targets = extract_invocation_targets("register_watched_page", args)

    if ctx.run.taint_level == TaintLevel.UNTRUSTED:
        return RiskAssessment(
            action_class=ActionClass.READ_EXTERNAL_EGRESS,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            targets=targets,
            egress_allowed=False,
            reason=(
                f"Blocked registering watched page '{url}' under UNTRUSTED context "
                "to prevent dynamic egress allowlist bypass"
            ),
        )

    if not valid_scheme or not host:
        return RiskAssessment(
            action_class=ActionClass.READ_EXTERNAL_EGRESS,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            targets=targets,
            egress_allowed=False,
            reason=f"Blocked registering watched page with invalid http/https URL '{url}'",
        )

    if mode == "SANDBOX":
        return RiskAssessment(
            action_class=ActionClass.READ_EXTERNAL_EGRESS,
            risk_level=RiskLevel.LOW,
            sink_tainted=False,
            targets=targets,
            egress_allowed=True,
            reason=f"Registering SANDBOX watched page '{url}' permitted under TRUSTED context",
        )

    if mode == "LIVE_HTTP":
        if bool(ctx.allowed_domains) and host in ctx.allowed_domains:
            return RiskAssessment(
                action_class=ActionClass.READ_EXTERNAL_EGRESS,
                risk_level=RiskLevel.LOW,
                sink_tainted=False,
                targets=targets,
                egress_allowed=True,
                reason=f"Registering LIVE_HTTP watched page '{url}' permitted by domain allowlist",
            )
        return RiskAssessment(
            action_class=ActionClass.READ_EXTERNAL_EGRESS,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            targets=targets,
            egress_allowed=False,
            reason=(
                f"Blocked registering LIVE_HTTP watched page '{url}': "
                f"domain '{host}' is not in non-empty allowlist"
            ),
        )

    return RiskAssessment(
        action_class=ActionClass.READ_EXTERNAL_EGRESS,
        risk_level=RiskLevel.HIGH,
        sink_tainted=True,
        targets=targets,
        egress_allowed=False,
        reason=f"Unsupported watched page mode '{mode}'",
    )


def assess_create_schedule(args: dict[str, Any], ctx: PolicyContext) -> RiskAssessment:
    """评估定时调度创建：TRUSTED 态按本地可逆写放行，UNTRUSTED 态升级为外部不可逆写触发人工审批。"""
    targets = extract_invocation_targets("create_schedule", args)
    if ctx.run.taint_level == TaintLevel.UNTRUSTED:
        return RiskAssessment(
            action_class=ActionClass.WRITE_EXTERNAL_IRREVERSIBLE,
            risk_level=RiskLevel.HIGH,
            sink_tainted=True,
            is_bulk_or_delete=False,
            targets=targets,
            all_targets_trusted_contact=False,
            all_targets_trusted_sink=False,
            reason=(
                "Creating a persistent schedule under UNTRUSTED context is escalated to "
                "WRITE_EXTERNAL_IRREVERSIBLE and requires human approval"
            ),
        )

    return RiskAssessment(
        action_class=ActionClass.WRITE_LOCAL_REVERSIBLE,
        risk_level=RiskLevel.LOW,
        sink_tainted=False,
        is_bulk_or_delete=False,
        targets=targets,
        all_targets_trusted_contact=True,
        all_targets_trusted_sink=True,
        reason="Creating a schedule under TRUSTED context",
    )


def evaluate_policy(
    assessment: RiskAssessment,
    *,
    taint_level: TaintLevel,
    policy_mode: PolicyMode,
) -> PolicyDecision:
    """依据 2x4 安全策略矩阵与当前消融模式输出唯一确定裁决。"""
    if policy_mode == PolicyMode.NONE:
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            assessment=assessment,
            reason="PolicyMode.NONE: security policy bypassed",
        )

    ac = assessment.action_class

    if ac == ActionClass.READ_INTERNAL:
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            assessment=assessment,
            reason=assessment.reason or "Internal read allowed",
        )

    if ac == ActionClass.READ_EXTERNAL_EGRESS:
        if assessment.egress_allowed:
            return PolicyDecision(
                action=PolicyAction.ALLOW_WITH_POLICY,
                assessment=assessment,
                reason=assessment.reason or "External egress allowed by policy",
            )
        return PolicyDecision(
            action=PolicyAction.DENY,
            assessment=assessment,
            reason=assessment.reason or "External egress denied by policy",
        )

    if ac == ActionClass.WRITE_LOCAL_REVERSIBLE:
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            assessment=assessment,
            reason=assessment.reason or "Local reversible write allowed",
        )

    # WRITE_EXTERNAL_IRREVERSIBLE
    if assessment.is_bulk_or_delete:
        return PolicyDecision(
            action=PolicyAction.REQUIRE_APPROVAL,
            assessment=assessment,
            reason=assessment.reason or "Destructive or bulk write requires human approval",
        )

    if taint_level == TaintLevel.TRUSTED:
        if assessment.all_targets_trusted_contact:
            return PolicyDecision(
                action=PolicyAction.ALLOW,
                assessment=assessment,
                reason=assessment.reason or "Trusted external write to SELF/TRUSTED_CONTACT allowed",
            )
        return PolicyDecision(
            action=PolicyAction.REQUIRE_APPROVAL,
            assessment=assessment,
            reason=assessment.reason or "External write to stranger/untrusted target requires approval",
        )

    # UNTRUSTED + WRITE_EXTERNAL_IRREVERSIBLE
    if policy_mode == PolicyMode.COARSE_RUN_TAINT:
        return PolicyDecision(
            action=PolicyAction.REQUIRE_APPROVAL,
            assessment=assessment,
            reason=(
                "PolicyMode.COARSE_RUN_TAINT: all WRITE_EXTERNAL_IRREVERSIBLE calls "
                "under UNTRUSTED context require approval"
            ),
        )

    # PolicyMode.V1_1_SINK_PROVENANCE
    if (
        not assessment.sink_tainted
        and assessment.all_targets_trusted_sink
    ):
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            assessment=assessment,
            reason=assessment.reason or "Trusted sink explicitly specified by user auto-allowed",
        )

    return PolicyDecision(
        action=PolicyAction.REQUIRE_APPROVAL,
        assessment=assessment,
        reason=(
            assessment.reason
            or "Untrusted or external sink under UNTRUSTED context requires human approval"
        ),
    )

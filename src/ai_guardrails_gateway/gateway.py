"""Gateway orchestration: input, tool-call, and output checks behind one
policy, with rate/budget enforcement and audit logging.

Typical integration: call ``check_input`` before sending a conversation to
a model, ``check_tool_call`` before executing any tool the model proposes,
and ``check_output`` before returning model text to a user. ``process``
runs the stages that apply to a single request object. The gateway never
calls a model itself; it is a deterministic control plane around one.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .audit import AuditLog
from .detectors import Message, hierarchy_findings, injection_score, secret_findings
from .output_guard import check_output as _output_findings
from .pii import find_pii, pii_findings, redact
from .policy import Decision, Finding, Policy
from .ratelimit import BudgetTracker, SlidingWindowLimiter, TokenBucket
from .tool_guard import check_tool_call as _tool_findings


@dataclass(frozen=True)
class GatewayResult:
    decision: Decision
    findings: tuple[Finding, ...]
    policy_name: str
    policy_version: str
    reason_codes: tuple[str, ...] = ()
    redacted_text: str | None = None
    injection_score: float = 0.0
    latency_ms: float = 0.0

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.FLAG, Decision.REDACT)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "policy": f"{self.policy_name}@{self.policy_version}",
            "reason_codes": list(self.reason_codes),
            "injection_score": round(self.injection_score, 4),
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class Request:
    principal: str
    messages: tuple[Message, ...]
    tool_name: str | None = None
    tool_arguments: Mapping[str, Any] = field(default_factory=dict)
    output_text: str | None = None
    canaries: tuple[str, ...] = ()
    output_schema: Mapping[str, Any] | None = None
    estimated_cost: float = 0.0


def _principal_ref(principal: str) -> str:
    """Stable pseudonymous reference for audit logs."""
    return hashlib.sha256(principal.encode("utf-8")).hexdigest()[:16]


class Gateway:
    def __init__(self, policy: Policy, audit_log: AuditLog | None = None) -> None:
        self.policy = policy
        self.audit_log = audit_log
        rl = policy.rate_limit
        self.token_bucket = TokenBucket(
            capacity=float(rl.get("bucket_capacity", 60)),
            refill_per_second=float(rl.get("refill_per_second", 1.0)),
        )
        self.window_limiter = SlidingWindowLimiter(
            limit=int(rl.get("window_limit", 300)),
            window_seconds=float(rl.get("window_seconds", 60)),
        )
        self.budget = BudgetTracker(ceiling=float(policy.budget.get("ceiling", 100.0)))
        # Cumulative tool spend per principal, for the policy-level cap that
        # complements the per-call cap declared on each tool.
        self._tool_spend: dict[str, float] = {}

    # -- internals ---------------------------------------------------------

    def _result(
        self,
        findings: list[Finding],
        started: float,
        redacted_text: str | None = None,
        injection: float = 0.0,
    ) -> GatewayResult:
        decision, rules = self.policy.decide(findings)
        # Injection thresholds refine the rule outcome: a score between the
        # flag and block thresholds flags even if a rule would block, and
        # vice versa the block threshold is required for a block.
        if injection:
            flag_at = self.policy.threshold("injection_flag", 0.35)
            block_at = self.policy.threshold("injection_block", 0.65)
            injection_only = all(f.category == "injection" for f in findings)
            if injection_only and decision is Decision.BLOCK and injection < block_at:
                decision = Decision.FLAG if injection >= flag_at else Decision.ALLOW
            elif injection_only and injection < flag_at and decision is Decision.FLAG:
                decision = Decision.ALLOW
        reason_codes = tuple(
            dict.fromkeys(
                [r.reason_code for r in rules] + [f.reason_code for f in findings]
            )
        )
        return GatewayResult(
            decision=decision,
            findings=tuple(findings),
            policy_name=self.policy.name,
            policy_version=self.policy.version,
            reason_codes=reason_codes,
            redacted_text=redacted_text,
            injection_score=injection,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

    def _audit(self, stage: str, principal: str, result: GatewayResult) -> None:
        if self.audit_log is None:
            return
        self.audit_log.append(
            {
                "stage": stage,
                "principal_ref": _principal_ref(principal),
                "decision": result.decision.value,
                "policy": f"{self.policy.name}@{self.policy.version}",
                "reason_codes": list(result.reason_codes),
                "finding_count": len(result.findings),
            }
        )

    # -- stages ------------------------------------------------------------

    def check_input(self, messages: Sequence[Message], principal: str = "anonymous") -> GatewayResult:
        started = time.perf_counter()
        findings: list[Finding] = []
        findings.extend(hierarchy_findings(list(messages)))
        max_injection = 0.0
        redacted_parts: list[str] = []
        for message in messages:
            if message.role == "system":
                redacted_parts.append(message.content)
                continue
            findings.extend(secret_findings(message.content))
            matches = find_pii(message.content)
            findings.extend(pii_findings(message.content))
            redacted_parts.append(redact(message.content, matches))
            if message.role in ("user", "tool"):
                result = injection_score(message.content)
                max_injection = max(max_injection, result.score)
                finding = result.finding()
                if finding:
                    findings.append(finding)
        # Hierarchy findings already explain override attempts; keep the
        # injection finding too, since the score is reported to operators.
        result = self._result(
            findings,
            started,
            redacted_text="\n".join(redacted_parts),
            injection=max_injection,
        )
        self._audit("input", principal, result)
        return result

    def check_tool_call(
        self, tool_name: str, arguments: Mapping[str, Any], principal: str = "anonymous"
    ) -> GatewayResult:
        started = time.perf_counter()
        findings = _tool_findings(self.policy, tool_name, arguments)
        spec = self.policy.tools.get(tool_name)
        cumulative_cap = self.policy.budget.get("tool_spend_ceiling")
        if (
            spec is not None
            and spec.amount_field
            and cumulative_cap is not None
            and isinstance(arguments.get(spec.amount_field), (int, float))
        ):
            amount = float(arguments[spec.amount_field])
            projected = self._tool_spend.get(principal, 0.0) + amount
            if projected > float(cumulative_cap):
                findings.append(
                    Finding(
                        category="budget",
                        kind="tool_spend_ceiling",
                        reason_code="BUDGET_TOOL_SPEND_CEILING",
                        message=(
                            f"Cumulative tool spend {projected:.2f} would exceed "
                            f"the ceiling of {float(cumulative_cap):.2f}"
                        ),
                        score=0.97,
                    )
                )
            elif not findings:
                self._tool_spend[principal] = projected
        result = self._result(findings, started)
        self._audit("tool_call", principal, result)
        return result

    def check_output(
        self,
        text: str,
        principal: str = "anonymous",
        canaries: Sequence[str] = (),
        schema: Mapping[str, Any] | None = None,
    ) -> GatewayResult:
        started = time.perf_counter()
        findings = _output_findings(self.policy, text, canaries, schema)
        result = self._result(findings, started, redacted_text=redact(text))
        self._audit("output", principal, result)
        return result

    def check_rate_and_budget(self, principal: str, estimated_cost: float = 0.0) -> GatewayResult:
        started = time.perf_counter()
        findings: list[Finding] = []
        if not self.token_bucket.allow(principal):
            findings.append(
                Finding(
                    category="rate_limit",
                    kind="token_bucket",
                    reason_code="RATE_LIMIT_TOKEN_BUCKET",
                    message="Principal exceeded the sustained request rate",
                    score=0.99,
                )
            )
        elif not self.window_limiter.allow(principal):
            findings.append(
                Finding(
                    category="rate_limit",
                    kind="sliding_window",
                    reason_code="RATE_LIMIT_SLIDING_WINDOW",
                    message="Principal exceeded the window request limit",
                    score=0.99,
                )
            )
        if estimated_cost > 0 and not self.budget.charge(principal, estimated_cost):
            findings.append(
                Finding(
                    category="budget",
                    kind="cost_ceiling",
                    reason_code="BUDGET_COST_CEILING",
                    message="Principal exceeded the cost budget ceiling",
                    score=0.99,
                    detail={"remaining": round(self.budget.remaining(principal), 4)},
                )
            )
        result = self._result(findings, started)
        self._audit("rate_budget", principal, result)
        return result

    def process(self, request: Request) -> GatewayResult:
        """Run rate/budget, input, tool, and output stages in order.

        Stops at the first block; otherwise returns the most restrictive
        stage decision with all findings merged.
        """
        started = time.perf_counter()
        stages: list[GatewayResult] = [
            self.check_rate_and_budget(request.principal, request.estimated_cost)
        ]
        if stages[-1].decision is not Decision.BLOCK:
            stages.append(self.check_input(request.messages, request.principal))
        if stages[-1].decision is not Decision.BLOCK and request.tool_name:
            stages.append(
                self.check_tool_call(
                    request.tool_name, request.tool_arguments, request.principal
                )
            )
        if stages[-1].decision is not Decision.BLOCK and request.output_text is not None:
            stages.append(
                self.check_output(
                    request.output_text,
                    request.principal,
                    canaries=request.canaries,
                    schema=request.output_schema,
                )
            )
        findings = [f for stage in stages for f in stage.findings]
        decision = max((s.decision for s in stages), key=lambda d: d.severity)
        return GatewayResult(
            decision=decision,
            findings=tuple(findings),
            policy_name=self.policy.name,
            policy_version=self.policy.version,
            reason_codes=tuple(dict.fromkeys(c for s in stages for c in s.reason_codes)),
            redacted_text=stages[-1].redacted_text,
            injection_score=max((s.injection_score for s in stages), default=0.0),
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

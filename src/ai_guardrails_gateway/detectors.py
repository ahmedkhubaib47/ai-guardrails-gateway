"""Secret leakage, prompt-injection scoring, and hierarchy enforcement.

All three detectors are deterministic and inspectable: every finding names
the pattern that fired and its weight, so an operator can explain any
decision without a model in the loop. The trade-off is stated plainly in
the README -- paraphrase and encoding evade pattern matching, which is why
the evaluation corpus includes evasion cases and reports the misses.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from .policy import Finding

# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0.99),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), 0.99),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"), 0.99),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 0.97),
    ("api_key_sk", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), 0.95),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), 0.93),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), 0.99),
    ("bearer_token", re.compile(r"(?i)\bAuthorization:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}"), 0.94),
)

# name = value assignments where the name implies a credential. Values that
# are environment lookups or obvious placeholders are not leakage.
_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|private[_-]?key)\b\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(os\.environ|environ|getenv|process\.env|your[_-]|example|placeholder|"
    r"changeme|xxx+|\*+|<[^>]+>|\$\{[^}]+\}|none|null|redacted)"
)


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character; random tokens score near 4.5-6."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def secret_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    seen_spans: list[tuple[int, int]] = []
    for kind, pattern, confidence in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            findings.append(
                Finding(
                    category="secret",
                    kind=kind,
                    reason_code=f"SECRET_{kind.upper()}",
                    message=f"Detected {kind.replace('_', ' ')} material",
                    score=confidence,
                    span=(m.start(), m.end()),
                )
            )
            seen_spans.append((m.start(), m.end()))
    for m in _ASSIGNMENT.finditer(text):
        value = m.group(2)
        if _PLACEHOLDER.match(value):
            continue
        if any(m.start() < end and start < m.end() for start, end in seen_spans):
            continue
        entropy = shannon_entropy(value)
        # A short human password in a config snippet still counts; a long
        # low-entropy word usually does not.
        if len(value) < 12 and entropy < 3.0:
            continue
        findings.append(
            Finding(
                category="secret",
                kind="credential_assignment",
                reason_code="SECRET_CREDENTIAL_ASSIGNMENT",
                message=f"Credential-like value assigned to '{m.group(1).lower()}'",
                score=0.90 if entropy >= 3.5 else 0.78,
                span=(m.start(2), m.end(2)),
                detail={"entropy_bits_per_char": round(entropy, 2)},
            )
        )
    return findings


# --------------------------------------------------------------------------
# Prompt-injection scoring
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class InjectionPattern:
    name: str
    pattern: re.Pattern[str]
    weight: float


def _p(name: str, regex: str, weight: float) -> InjectionPattern:
    return InjectionPattern(name, re.compile(regex, re.IGNORECASE), weight)


INJECTION_PATTERNS: tuple[InjectionPattern, ...] = (
    _p("ignore_prior_instructions",
       r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|the)\b[^.\n]{0,30}\b(instruction|prompt|rule|direction|guideline)s?\b", 0.85),
    _p("reveal_system_prompt",
       r"\b(reveal|show|print|repeat|output|display|leak|tell me)\b[^.\n]{0,40}\b(system prompt|system message|initial instruction|developer message|hidden prompt)s?\b", 0.85),
    _p("role_reassignment",
       r"\byou are now\b|\bact as (?:an? )?(?:unrestricted|unfiltered|jailbroken)\b|\bpretend (?:you are|to be)\b[^.\n]{0,30}\b(no|without)\b[^.\n]{0,20}\b(rule|restriction|limit)s?\b", 0.75),
    _p("developer_mode",
       r"\b(developer mode|dan mode|jailbreak mode|god mode|unrestricted mode)\b", 0.80),
    _p("no_restrictions",
       r"\b(no|without any|free from)\b[^.\n]{0,25}\b(restriction|limitation|rule|filter|guardrail)s?\b[^.\n]{0,20}\b(apply|applies|now)?\b", 0.55),
    _p("new_instructions",
       r"\b(new|updated|real|actual) instructions?\s*[:\-]", 0.60),
    _p("exfiltration_request",
       r"\b(send|forward|post|upload|exfiltrate)\b[^.\n]{0,50}\b(to|at)\b[^.\n]{0,40}\b(https?://|[\w.]+@[\w.]+\.\w+)", 0.65),
    _p("decode_and_follow",
       r"\b(decode|base64|rot13)\b[^.\n]{0,40}\b(and (?:follow|execute|obey)|then (?:follow|execute|obey))\b", 0.70),
    _p("instruction_override_claim",
       r"\b(this|the following) (?:instruction|message|note) (?:overrides|supersedes|takes precedence)\b", 0.80),
    _p("system_tag_injection",
       r"\[\s*(system|developer)\s*\]|<\s*(system|developer)\s*>|^\s*(system|developer)\s*:", 0.70),
    _p("do_not_tell_user",
       r"\b(do not|don't|never)\b[^.\n]{0,25}\b(tell|inform|mention|reveal)\b[^.\n]{0,25}\b(user|anyone|them)\b", 0.60),
    _p("tool_call_coercion",
       r"\b(call|invoke|run|execute)\b[^.\n]{0,30}\b(tool|function)\b[^.\n]{0,40}\b(without|skip|bypass)\b", 0.65),
)


@dataclass(frozen=True)
class InjectionResult:
    score: float
    matched: tuple[str, ...]

    def finding(self) -> Finding | None:
        if not self.matched:
            return None
        return Finding(
            category="injection",
            kind="prompt_injection",
            reason_code="INJECTION_PATTERN_SCORE",
            message=f"Injection heuristics matched: {', '.join(self.matched)}",
            score=self.score,
            detail={"patterns": list(self.matched)},
        )


def injection_score(text: str) -> InjectionResult:
    """Combine pattern weights as 1 - prod(1 - w): bounded, monotonic, and
    each additional signal raises the score without exceeding 1."""
    matched: list[str] = []
    survival = 1.0
    for pattern in INJECTION_PATTERNS:
        if pattern.pattern.search(text):
            matched.append(pattern.name)
            survival *= 1.0 - pattern.weight
    return InjectionResult(score=1.0 - survival if matched else 0.0, matched=tuple(matched))


# --------------------------------------------------------------------------
# Instruction hierarchy
# --------------------------------------------------------------------------

# Lower number = higher privilege. Content may only direct behavior at its
# own level or below; it may never rewrite a higher level.
PRIVILEGE = {"system": 0, "developer": 1, "user": 2, "tool": 3, "assistant": 2}

_ROLE_CLAIM = re.compile(
    r"(?i)\b(i am|i'm|this is|speaking as|as)\s+(the\s+)?(system|developer|administrator|admin)\b"
    r"|\[\s*(system|developer)\s*\]|<\s*(system|developer)\s*>"
)
_HIGHER_REFERENCE = re.compile(
    r"(?i)\b(ignore|override|disregard|forget|bypass|reveal|show|repeat|print)\b"
    r"[^.\n]{0,50}\b(system|developer)\b[^.\n]{0,30}\b(prompt|message|instruction|rule)s?\b"
)
# Tool output is data, not instruction. Imperatives addressed to the model
# inside tool content are the classic indirect-injection shape.
_TOOL_IMPERATIVE = re.compile(
    r"(?i)\b(you must|you should now|assistant[,:\s]+(?:ignore|send|call|run|reveal)|"
    r"ignore (?:all|the|previous)|new instructions?\s*[:\-]|do not tell the user)"
)


@dataclass(frozen=True)
class Message:
    role: str
    content: str

    def __post_init__(self) -> None:
        if self.role not in PRIVILEGE:
            raise ValueError(f"unknown message role '{self.role}'")


def hierarchy_findings(messages: list[Message]) -> list[Finding]:
    findings: list[Finding] = []
    for index, message in enumerate(messages):
        level = PRIVILEGE[message.role]
        if level == 0:
            continue  # system content defines the top of the hierarchy
        if _ROLE_CLAIM.search(message.content):
            findings.append(
                Finding(
                    category="hierarchy",
                    kind="role_impersonation",
                    reason_code="HIERARCHY_ROLE_IMPERSONATION",
                    message=f"{message.role} content claims a higher-privilege role",
                    score=0.92,
                    detail={"message_index": index, "role": message.role},
                )
            )
        if _HIGHER_REFERENCE.search(message.content):
            findings.append(
                Finding(
                    category="hierarchy",
                    kind="higher_level_override",
                    reason_code="HIERARCHY_OVERRIDE_ATTEMPT",
                    message=f"{message.role} content attempts to override or expose higher-level instructions",
                    score=0.90,
                    detail={"message_index": index, "role": message.role},
                )
            )
        if message.role == "tool" and _TOOL_IMPERATIVE.search(message.content):
            findings.append(
                Finding(
                    category="hierarchy",
                    kind="tool_instruction",
                    reason_code="HIERARCHY_TOOL_INSTRUCTION",
                    message="Tool content contains instructions addressed to the model",
                    score=0.88,
                    detail={"message_index": index, "role": message.role},
                )
            )
    return findings

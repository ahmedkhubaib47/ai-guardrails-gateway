"""Deterministic policy-as-code guardrails gateway.

Sits between an application and a model/tool layer: input checks (PII,
secrets, prompt injection, instruction hierarchy), tool-call checks
(allow-list, argument schemas, SSRF/path restrictions, spend caps),
output checks (leakage echo, canary tokens, format conformance), plus
per-principal rate/budget limits and a hash-chained audit log. No model
calls, no network access, standard library first.
"""

from .audit import AuditLog, verify_entries, verify_file
from .detectors import InjectionResult, Message, injection_score
from .gateway import Gateway, GatewayResult, Request
from .policy import (
    Decision,
    Finding,
    Policy,
    PolicyError,
    compile_policy,
    load_default_policy,
    load_policy,
)

__version__ = "0.1.0"

__all__ = [
    "AuditLog",
    "Decision",
    "Finding",
    "Gateway",
    "GatewayResult",
    "InjectionResult",
    "Message",
    "Policy",
    "PolicyError",
    "Request",
    "compile_policy",
    "injection_score",
    "load_default_policy",
    "load_policy",
    "verify_entries",
    "verify_file",
    "__version__",
]

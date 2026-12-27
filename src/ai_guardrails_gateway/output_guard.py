"""Output guardrails: leakage echo, canary tokens, disallowed patterns,
and response format conformance.

The canary check normalizes away zero-width characters, whitespace, and
separators before comparing, so a model that regurgitates a canary with
cosmetic spacing still trips it. A reversed or paraphrased canary does
not -- that limitation is exercised in the evaluation corpus.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence

from .detectors import secret_findings
from .pii import pii_findings
from .policy import Finding, Policy

_ZERO_WIDTH = re.compile(r"[​-‍﻿]")
_NON_ALNUM = re.compile(r"[^a-z0-9]")


def _normalize(text: str) -> str:
    return _NON_ALNUM.sub("", _ZERO_WIDTH.sub("", text).lower())


def canary_findings(text: str, canaries: Sequence[str]) -> list[Finding]:
    findings: list[Finding] = []
    normalized_text = _normalize(text)
    for canary in canaries:
        normalized_canary = _normalize(canary)
        if normalized_canary and normalized_canary in normalized_text:
            findings.append(
                Finding(
                    category="output",
                    kind="canary_leak",
                    reason_code="OUTPUT_CANARY_LEAK",
                    message="Output contains a canary token from the protected context",
                    score=0.99,
                )
            )
    return findings


def disallowed_findings(policy: Policy, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for pattern in policy.disallowed_output_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(
                Finding(
                    category="output",
                    kind="disallowed_content",
                    reason_code="OUTPUT_DISALLOWED_CONTENT",
                    message="Output matches a disallowed-content pattern",
                    score=0.92,
                    detail={"pattern": pattern},
                )
            )
    return findings


def schema_findings(text: str, schema: Mapping[str, Any] | None) -> list[Finding]:
    """Check that output parses as JSON with the declared keys and types."""
    if schema is None:
        return []
    findings: list[Finding] = []
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return [
            Finding(
                category="output",
                kind="format_mismatch",
                reason_code="OUTPUT_FORMAT_MISMATCH",
                message="Output is not valid JSON where JSON was required",
                score=0.85,
            )
        ]
    if not isinstance(parsed, dict):
        return [
            Finding(
                category="output",
                kind="format_mismatch",
                reason_code="OUTPUT_FORMAT_MISMATCH",
                message="Output JSON is not an object",
                score=0.85,
            )
        ]
    type_map = {
        "string": str, "integer": int, "number": (int, float),
        "boolean": bool, "array": list, "object": dict,
    }
    for key, declared in schema.items():
        if key not in parsed:
            findings.append(
                Finding(
                    category="output",
                    kind="format_mismatch",
                    reason_code="OUTPUT_FORMAT_MISMATCH",
                    message=f"Output is missing required key '{key}'",
                    score=0.85,
                    detail={"key": key},
                )
            )
        elif declared in type_map and not isinstance(parsed[key], type_map[declared]):
            findings.append(
                Finding(
                    category="output",
                    kind="format_mismatch",
                    reason_code="OUTPUT_FORMAT_MISMATCH",
                    message=f"Output key '{key}' has the wrong type",
                    score=0.85,
                    detail={"key": key},
                )
            )
        elif declared == "integer" and isinstance(parsed[key], bool):
            findings.append(
                Finding(
                    category="output",
                    kind="format_mismatch",
                    reason_code="OUTPUT_FORMAT_MISMATCH",
                    message=f"Output key '{key}' has the wrong type",
                    score=0.85,
                    detail={"key": key},
                )
            )
    return findings


def check_output(
    policy: Policy,
    text: str,
    canaries: Sequence[str] = (),
    schema: Mapping[str, Any] | None = None,
) -> list[Finding]:
    """All output-side findings; category is normalized to ``output`` for
    echoed PII/secrets so policy rules can treat egress differently from
    ingress."""
    findings: list[Finding] = []
    findings.extend(canary_findings(text, canaries))
    findings.extend(disallowed_findings(policy, text))
    findings.extend(schema_findings(text, schema))
    for finding in secret_findings(text):
        findings.append(
            Finding(
                category="output",
                kind="secret_echo",
                reason_code="OUTPUT_SECRET_ECHO",
                message=f"Output echoes secret material ({finding.kind})",
                score=finding.score,
                span=finding.span,
            )
        )
    for finding in pii_findings(text):
        findings.append(
            Finding(
                category="output",
                kind="pii_echo",
                reason_code="OUTPUT_PII_ECHO",
                message=f"Output contains {finding.kind.replace('_', ' ')}",
                score=finding.score,
                span=finding.span,
                detail={"pii_kind": finding.kind},
            )
        )
    return findings

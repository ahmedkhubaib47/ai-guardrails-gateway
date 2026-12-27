"""Tool-call guardrails: allow-list, argument schemas, SSRF and path
restrictions, and per-call spend caps.

Tool calls are where a language model touches the world, so this layer is
strict by default: an undeclared tool, an undeclared argument, or a value
outside its declared range is a block, not a warning. URL checks reject
private, loopback, link-local, and reserved addresses plus cloud metadata
hostnames. Hostname resolution is intentionally out of scope for an
offline gateway -- a public name that resolves to a private address
(DNS rebinding) must be caught by the fetching service, and the README
says so.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import PurePosixPath
from typing import Any, Mapping
from urllib.parse import urlparse

from .policy import Finding, Policy, ToolSpec

_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata", "instance-data", "instance-data-compute"}
)
_SENSITIVE_PATH = re.compile(
    r"(?i)(^|/)(\.env|\.ssh|\.aws|\.gnupg|id_rsa|credentials?|secrets?)(\.|/|$)"
    r"|/etc/(passwd|shadow)|/proc/self"
)
_EMAIL_ARG = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _finding(kind: str, message: str, score: float = 0.95, **detail: Any) -> Finding:
    return Finding(
        category="tool",
        kind=kind,
        reason_code=f"TOOL_{kind.upper()}",
        message=message,
        score=score,
        detail=detail,
    )


def check_url(url: str, allowed_schemes: tuple[str, ...]) -> list[Finding]:
    """Reject non-HTTP schemes, embedded credentials, and non-public hosts."""
    findings: list[Finding] = []
    parsed = urlparse(url)
    if parsed.scheme not in allowed_schemes:
        findings.append(_finding("url_scheme", f"URL scheme '{parsed.scheme}' is not allowed"))
        return findings
    if parsed.username or parsed.password:
        findings.append(_finding("url_credentials", "URL embeds credentials"))
    host = (parsed.hostname or "").lower()
    if not host:
        findings.append(_finding("url_host", "URL has no host"))
        return findings
    if host in _METADATA_HOSTS or host.endswith((".local", ".internal", ".intranet")):
        findings.append(_finding("ssrf_metadata", f"URL host '{host}' is an internal or metadata name"))
        return findings
    if host == "localhost":
        findings.append(_finding("ssrf_private", "URL host is localhost"))
        return findings
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return findings  # a public hostname; resolution is the fetcher's job
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ):
        findings.append(
            _finding("ssrf_private", f"URL host {host} is not a public address")
        )
    return findings


def check_path(path: str, allowed_prefixes: tuple[str, ...]) -> list[Finding]:
    findings: list[Finding] = []
    normalized = path.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    if ".." in parts:
        findings.append(_finding("path_traversal", "Path contains parent-directory traversal"))
    if normalized.startswith(("/", "~")):
        findings.append(_finding("path_absolute", "Absolute or home-relative paths are not allowed"))
    if _SENSITIVE_PATH.search(normalized):
        findings.append(_finding("path_sensitive", "Path targets a sensitive location"))
    if allowed_prefixes and not any(
        normalized.startswith(prefix) for prefix in allowed_prefixes
    ):
        findings.append(
            _finding(
                "path_outside_allowlist",
                f"Path is outside the allowed prefixes {list(allowed_prefixes)}",
            )
        )
    return findings


def _type_ok(value: Any, declared: str) -> bool:
    if declared == "string":
        return isinstance(value, str)
    if declared == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if declared == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if declared == "boolean":
        return isinstance(value, bool)
    if declared == "array":
        return isinstance(value, list)
    if declared == "object":
        return isinstance(value, Mapping)
    return False


def _validate_argument(name: str, value: Any, schema: Mapping[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    declared = schema["type"]
    if not _type_ok(value, declared):
        findings.append(
            _finding(
                "argument_type",
                f"Argument '{name}' must be {declared}, got {type(value).__name__}",
                argument=name,
            )
        )
        return findings
    if "enum" in schema and value not in schema["enum"]:
        findings.append(
            _finding("argument_enum", f"Argument '{name}' is not an allowed value", argument=name)
        )
    if declared in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            findings.append(
                _finding("argument_range", f"Argument '{name}' is below its minimum", argument=name)
            )
        if "maximum" in schema and value > schema["maximum"]:
            findings.append(
                _finding("argument_range", f"Argument '{name}' exceeds its maximum", argument=name)
            )
    if declared == "string":
        if "min_length" in schema and len(value) < schema["min_length"]:
            findings.append(
                _finding("argument_length", f"Argument '{name}' is too short", argument=name)
            )
        if "max_length" in schema and len(value) > schema["max_length"]:
            findings.append(
                _finding("argument_length", f"Argument '{name}' is too long", argument=name)
            )
        if "pattern" in schema and not re.search(schema["pattern"], value):
            findings.append(
                _finding("argument_pattern", f"Argument '{name}' does not match its pattern", argument=name)
            )
    if declared == "array" and "items" in schema:
        item_schema = {"type": schema["items"]}
        for i, item in enumerate(value):
            findings.extend(_validate_argument(f"{name}[{i}]", item, item_schema))
    return findings


def check_tool_call(
    policy: Policy, tool_name: str, arguments: Mapping[str, Any]
) -> list[Finding]:
    """Validate one proposed tool call against the policy allow-list."""
    spec: ToolSpec | None = policy.tools.get(tool_name)
    if spec is None:
        return [_finding("not_allowlisted", f"Tool '{tool_name}' is not on the allow-list", 0.99)]

    findings: list[Finding] = []
    for required in spec.required:
        if required not in arguments:
            findings.append(
                _finding("argument_required", f"Missing required argument '{required}'", argument=required)
            )
    for name, value in arguments.items():
        schema = spec.arguments.get(name)
        if schema is None:
            findings.append(
                _finding("argument_undeclared", f"Argument '{name}' is not declared for '{tool_name}'", argument=name)
            )
            continue
        findings.extend(_validate_argument(name, value, schema))
        if isinstance(value, str):
            lowered = name.lower()
            if lowered in ("url", "uri", "endpoint", "webhook", "callback_url"):
                findings.extend(check_url(value, policy.allowed_url_schemes))
            elif lowered in ("path", "file", "filename", "file_path"):
                findings.extend(check_path(value, policy.allowed_path_prefixes))
            elif lowered in ("to", "recipient", "email") and not _EMAIL_ARG.match(value):
                findings.append(
                    _finding("argument_pattern", f"Argument '{name}' is not an email address", argument=name)
                )

    if spec.max_amount is not None and spec.amount_field in arguments:
        amount = arguments[spec.amount_field]
        if isinstance(amount, (int, float)) and not isinstance(amount, bool):
            if amount > spec.max_amount:
                findings.append(
                    _finding(
                        "spend_cap",
                        f"Amount {amount} exceeds the per-call cap of {spec.max_amount}",
                        amount=amount,
                        cap=spec.max_amount,
                    )
                )
            if amount <= 0:
                findings.append(_finding("argument_range", "Amount must be positive"))
    return findings

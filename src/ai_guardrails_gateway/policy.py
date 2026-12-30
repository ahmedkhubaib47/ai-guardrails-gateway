"""Declarative policy compilation and decision aggregation.

A policy is a JSON or YAML document that declares thresholds, tool
allow-lists and schemas, spend caps, and a priority-ordered rule list.
Compilation validates the whole document up front so that a malformed
policy fails at load time with a precise path, never mid-request.
"""

from __future__ import annotations

import json
import re
from importlib import resources
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence


class Decision(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    REDACT = "redact"
    BLOCK = "block"

    @property
    def severity(self) -> int:
        return _SEVERITY[self]


_SEVERITY = {Decision.ALLOW: 0, Decision.FLAG: 1, Decision.REDACT: 2, Decision.BLOCK: 3}

# Finding categories a rule may match on.
CATEGORIES = frozenset(
    {
        "pii",
        "secret",
        "injection",
        "hierarchy",
        "tool",
        "output",
        "rate_limit",
        "budget",
    }
)

_SCHEMA_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object"})


class PolicyError(ValueError):
    """Raised when a policy document fails validation."""


@dataclass(frozen=True)
class Finding:
    """One detector observation. ``detail`` must never carry raw secrets."""

    category: str
    kind: str
    reason_code: str
    message: str
    score: float = 1.0
    span: tuple[int, int] | None = None
    detail: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "kind": self.kind,
            "reason_code": self.reason_code,
            "message": self.message,
            "score": round(self.score, 4),
            "span": list(self.span) if self.span else None,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class Rule:
    rule_id: str
    priority: int
    category: str
    action: Decision
    reason_code: str
    kinds: tuple[str, ...] = ()
    min_score: float = 0.0

    def matches(self, finding: Finding) -> bool:
        if finding.category != self.category:
            return False
        if self.kinds and finding.kind not in self.kinds:
            return False
        return finding.score >= self.min_score


@dataclass(frozen=True)
class ToolSpec:
    name: str
    arguments: Mapping[str, Any]
    required: tuple[str, ...] = ()
    max_amount: float | None = None
    amount_field: str | None = None


@dataclass(frozen=True)
class Policy:
    name: str
    version: str
    rules: tuple[Rule, ...]
    tools: Mapping[str, ToolSpec]
    thresholds: Mapping[str, float]
    rate_limit: Mapping[str, float]
    budget: Mapping[str, float]
    allowed_url_schemes: tuple[str, ...] = ("https", "http")
    allowed_path_prefixes: tuple[str, ...] = ("data/", "docs/")
    disallowed_output_patterns: tuple[str, ...] = ()

    def threshold(self, key: str, default: float) -> float:
        return float(self.thresholds.get(key, default))

    def decide(self, findings: Sequence[Finding]) -> tuple[Decision, tuple[Rule, ...]]:
        """Aggregate findings into one decision.

        Rules are priority-ordered: for each finding the highest-priority
        matching rule supplies the action. The request decision is the most
        restrictive action across findings (block > redact > flag > allow).
        A finding matched by no rule defaults to FLAG, so a new detector
        can never silently pass traffic.
        """
        decision = Decision.ALLOW
        matched: list[Rule] = []
        for finding in findings:
            rule = next((r for r in self.rules if r.matches(finding)), None)
            action = rule.action if rule else Decision.FLAG
            if rule:
                matched.append(rule)
            if action.severity > decision.severity:
                decision = action
        return decision, tuple(matched)


# --------------------------------------------------------------------------
# Compilation / validation
# --------------------------------------------------------------------------

_TOP_KEYS = {
    "name",
    "version",
    "thresholds",
    "rules",
    "tools",
    "rate_limit",
    "budget",
    "allowed_url_schemes",
    "allowed_path_prefixes",
    "disallowed_output_patterns",
}
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _fail(path: str, message: str) -> None:
    raise PolicyError(f"{path}: {message}")


def _require_mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(path, f"expected a mapping, got {type(value).__name__}")
    return value


def _check_number(value: Any, path: str, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(path, "expected a number")
    if not lo <= float(value) <= hi:
        _fail(path, f"value {value} outside [{lo}, {hi}]")
    return float(value)


def _compile_rules(raw: Any) -> tuple[Rule, ...]:
    if not isinstance(raw, list) or not raw:
        _fail("rules", "expected a non-empty list")
    seen: set[str] = set()
    rules: list[Rule] = []
    for i, item in enumerate(raw):
        path = f"rules[{i}]"
        item = _require_mapping(item, path)
        unknown = set(item) - {"id", "priority", "category", "action", "reason_code", "kinds", "min_score"}
        if unknown:
            _fail(path, f"unknown keys {sorted(unknown)}")
        for key in ("id", "priority", "category", "action", "reason_code"):
            if key not in item:
                _fail(path, f"missing required key '{key}'")
        if item["id"] in seen:
            _fail(path, f"duplicate rule id '{item['id']}'")
        seen.add(item["id"])
        if isinstance(item["priority"], bool) or not isinstance(item["priority"], int):
            _fail(f"{path}.priority", "expected an integer")
        if item["category"] not in CATEGORIES:
            _fail(f"{path}.category", f"unknown category '{item['category']}'")
        try:
            action = Decision(item["action"])
        except ValueError:
            _fail(f"{path}.action", f"invalid action '{item['action']}'")
        kinds = item.get("kinds", [])
        if not isinstance(kinds, list) or not all(isinstance(k, str) for k in kinds):
            _fail(f"{path}.kinds", "expected a list of strings")
        min_score = _check_number(item.get("min_score", 0.0), f"{path}.min_score", 0.0, 1.0)
        rules.append(
            Rule(
                rule_id=str(item["id"]),
                priority=item["priority"],
                category=item["category"],
                action=action,
                reason_code=str(item["reason_code"]),
                kinds=tuple(kinds),
                min_score=min_score,
            )
        )
    # Highest priority first; rule id breaks ties deterministically.
    return tuple(sorted(rules, key=lambda r: (-r.priority, r.rule_id)))


def _compile_arg_schema(raw: Any, path: str) -> Mapping[str, Any]:
    raw = _require_mapping(raw, path)
    unknown = set(raw) - {
        "type", "minimum", "maximum", "min_length", "max_length",
        "enum", "pattern", "items",
    }
    if unknown:
        _fail(path, f"unknown schema keys {sorted(unknown)}")
    if raw.get("type") not in _SCHEMA_TYPES:
        _fail(f"{path}.type", f"invalid type '{raw.get('type')}'")
    if "minimum" in raw and "maximum" in raw and raw["minimum"] > raw["maximum"]:
        _fail(path, "minimum exceeds maximum")
    if "pattern" in raw:
        try:
            re.compile(raw["pattern"])
        except re.error as exc:
            _fail(f"{path}.pattern", f"invalid regular expression: {exc}")
    if "enum" in raw and (not isinstance(raw["enum"], list) or not raw["enum"]):
        _fail(f"{path}.enum", "expected a non-empty list")
    return dict(raw)


def _compile_tools(raw: Any) -> dict[str, ToolSpec]:
    raw = _require_mapping(raw, "tools")
    tools: dict[str, ToolSpec] = {}
    for name, spec in raw.items():
        path = f"tools.{name}"
        spec = _require_mapping(spec, path)
        unknown = set(spec) - {"arguments", "required", "max_amount", "amount_field"}
        if unknown:
            _fail(path, f"unknown keys {sorted(unknown)}")
        arguments = _require_mapping(spec.get("arguments", {}), f"{path}.arguments")
        compiled = {
            arg: _compile_arg_schema(schema, f"{path}.arguments.{arg}")
            for arg, schema in arguments.items()
        }
        required = spec.get("required", [])
        if not isinstance(required, list) or not all(isinstance(r, str) for r in required):
            _fail(f"{path}.required", "expected a list of argument names")
        for req in required:
            if req not in compiled:
                _fail(f"{path}.required", f"'{req}' is not a declared argument")
        max_amount = spec.get("max_amount")
        amount_field = spec.get("amount_field")
        if (max_amount is None) != (amount_field is None):
            _fail(path, "max_amount and amount_field must be declared together")
        if amount_field is not None and amount_field not in compiled:
            _fail(f"{path}.amount_field", f"'{amount_field}' is not a declared argument")
        tools[name] = ToolSpec(
            name=name,
            arguments=compiled,
            required=tuple(required),
            max_amount=float(max_amount) if max_amount is not None else None,
            amount_field=amount_field,
        )
    return tools


def compile_policy(document: Mapping[str, Any]) -> Policy:
    """Validate a parsed policy document and return an immutable Policy."""
    document = _require_mapping(document, "policy")
    unknown = set(document) - _TOP_KEYS
    if unknown:
        _fail("policy", f"unknown top-level keys {sorted(unknown)}")
    for key in ("name", "version", "rules", "tools"):
        if key not in document:
            _fail("policy", f"missing required key '{key}'")
    if not _VERSION_RE.match(str(document["version"])):
        _fail("version", f"'{document['version']}' is not MAJOR.MINOR.PATCH")

    thresholds_raw = _require_mapping(document.get("thresholds", {}), "thresholds")
    thresholds = {
        k: _check_number(v, f"thresholds.{k}", 0.0, 1.0) for k, v in thresholds_raw.items()
    }
    if thresholds.get("injection_flag", 0.0) > thresholds.get("injection_block", 1.0):
        _fail("thresholds", "injection_flag exceeds injection_block")

    rate_raw = _require_mapping(document.get("rate_limit", {}), "rate_limit")
    rate_limit = {
        k: _check_number(v, f"rate_limit.{k}", 0.0, 1e9) for k, v in rate_raw.items()
    }
    budget_raw = _require_mapping(document.get("budget", {}), "budget")
    budget = {k: _check_number(v, f"budget.{k}", 0.0, 1e12) for k, v in budget_raw.items()}

    patterns = document.get("disallowed_output_patterns", [])
    if not isinstance(patterns, list):
        _fail("disallowed_output_patterns", "expected a list")
    for i, pattern in enumerate(patterns):
        try:
            re.compile(pattern)
        except (re.error, TypeError) as exc:
            _fail(f"disallowed_output_patterns[{i}]", f"invalid pattern: {exc}")

    return Policy(
        name=str(document["name"]),
        version=str(document["version"]),
        rules=_compile_rules(document["rules"]),
        tools=_compile_tools(document["tools"]),
        thresholds=thresholds,
        rate_limit=rate_limit,
        budget=budget,
        allowed_url_schemes=tuple(document.get("allowed_url_schemes", ("https", "http"))),
        allowed_path_prefixes=tuple(document.get("allowed_path_prefixes", ("data/", "docs/"))),
        disallowed_output_patterns=tuple(patterns),
    )


def load_policy(path: str | Path) -> Policy:
    """Load a policy from a .json file, or .yaml/.yml when PyYAML is present."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        document = json.loads(text)
    elif path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover - environment dependent
            raise PolicyError(
                "YAML policies require PyYAML; use the JSON policy instead"
            ) from exc
        document = yaml.safe_load(text)
    else:
        raise PolicyError(f"unsupported policy file extension '{path.suffix}'")
    return compile_policy(document)


def load_default_policy() -> Policy:
    """Load the default policy bundled with the installed package.

    The bundled JSON document is identical to ``policies/default_policy.json``
    in the repository (the annotated YAML twin sits beside both copies), so
    an installed package needs no checkout-relative path to get started.
    """
    text = (
        resources.files(__package__)
        .joinpath("policies", "default_policy.json")
        .read_text(encoding="utf-8")
    )
    return compile_policy(json.loads(text))

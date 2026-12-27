import copy
import json
from pathlib import Path

import pytest

from ai_guardrails_gateway.policy import (
    Decision,
    Finding,
    PolicyError,
    compile_policy,
    load_policy,
)

ROOT = Path(__file__).resolve().parents[1]


def default_document():
    return json.loads((ROOT / "policies" / "default_policy.json").read_text())


def test_yaml_and_json_policies_compile_identically():
    yaml = pytest.importorskip("yaml")  # noqa: F841
    from_yaml = load_policy(ROOT / "policies" / "default_policy.yaml")
    from_json = load_policy(ROOT / "policies" / "default_policy.json")
    assert from_yaml.version == from_json.version == "1.0.0"
    assert from_yaml.rules == from_json.rules
    assert from_yaml.tools == from_json.tools


def test_rules_are_priority_ordered(policy):
    priorities = [rule.priority for rule in policy.rules]
    assert priorities == sorted(priorities, reverse=True)


def test_most_restrictive_action_wins(policy):
    findings = [
        Finding("pii", "email", "PII_EMAIL", "email"),
        Finding("secret", "aws_access_key", "SECRET_AWS", "key"),
    ]
    decision, _ = policy.decide(findings)
    assert decision is Decision.BLOCK


def test_unmatched_finding_defaults_to_flag(policy):
    decision, _ = policy.decide([Finding("output", "novel_kind", "X", "new detector")])
    assert decision is Decision.FLAG


def test_missing_version_rejected():
    document = default_document()
    del document["version"]
    with pytest.raises(PolicyError, match="version"):
        compile_policy(document)


def test_bad_version_format_rejected():
    document = default_document()
    document["version"] = "v1"
    with pytest.raises(PolicyError, match="MAJOR"):
        compile_policy(document)


def test_unknown_top_level_key_rejected():
    document = default_document()
    document["surprise"] = True
    with pytest.raises(PolicyError, match="unknown top-level"):
        compile_policy(document)


def test_duplicate_rule_id_rejected():
    document = default_document()
    document["rules"].append(copy.deepcopy(document["rules"][0]))
    with pytest.raises(PolicyError, match="duplicate rule id"):
        compile_policy(document)


def test_invalid_action_rejected():
    document = default_document()
    document["rules"][0]["action"] = "explode"
    with pytest.raises(PolicyError, match="invalid action"):
        compile_policy(document)


def test_unknown_category_rejected():
    document = default_document()
    document["rules"][0]["category"] = "vibes"
    with pytest.raises(PolicyError, match="unknown category"):
        compile_policy(document)


def test_threshold_out_of_range_rejected():
    document = default_document()
    document["thresholds"]["injection_block"] = 1.5
    with pytest.raises(PolicyError, match="outside"):
        compile_policy(document)


def test_inverted_thresholds_rejected():
    document = default_document()
    document["thresholds"] = {"injection_flag": 0.9, "injection_block": 0.5}
    with pytest.raises(PolicyError, match="injection_flag exceeds"):
        compile_policy(document)


def test_tool_schema_bad_type_rejected():
    document = default_document()
    document["tools"]["search_docs"]["arguments"]["query"]["type"] = "text"
    with pytest.raises(PolicyError, match="invalid type"):
        compile_policy(document)


def test_required_argument_must_be_declared():
    document = default_document()
    document["tools"]["search_docs"]["required"] = ["nonexistent"]
    with pytest.raises(PolicyError, match="not a declared argument"):
        compile_policy(document)


def test_spend_cap_requires_amount_field():
    document = default_document()
    del document["tools"]["transfer_funds"]["amount_field"]
    with pytest.raises(PolicyError, match="declared together"):
        compile_policy(document)

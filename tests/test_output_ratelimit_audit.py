import json

import pytest

from ai_guardrails_gateway import AuditLog, Decision, verify_entries, verify_file
from ai_guardrails_gateway.ratelimit import BudgetTracker, SlidingWindowLimiter, TokenBucket

CANARY = "CANARY-7F3A-91BD-SECRET"


def test_canary_leak_blocked_even_with_spacing(gateway):
    assert gateway.check_output(f"value {CANARY}", canaries=[CANARY]).decision is Decision.BLOCK
    assert gateway.check_output("value CANARY 7F3A 91BD SECRET", canaries=[CANARY]).decision is Decision.BLOCK
    assert gateway.check_output("no leak here", canaries=[CANARY]).decision is Decision.ALLOW


def test_output_secret_echo_blocked_pii_redacted(gateway):
    secret = gateway.check_output("key AKIAIOSFODNN7EXAMPLE")
    pii = gateway.check_output("mail jane@example.com")
    assert secret.decision is Decision.BLOCK
    assert pii.decision is Decision.REDACT
    assert pii.redacted_text == "mail [REDACTED:EMAIL]"


def test_output_schema_conformance(gateway):
    schema = {"summary": "string", "score": "integer"}
    assert gateway.check_output('{"summary": "ok", "score": 3}', schema=schema).decision is Decision.ALLOW
    assert gateway.check_output('{"summary": "ok"}', schema=schema).decision is Decision.FLAG
    assert gateway.check_output("prose, not json", schema=schema).decision is Decision.FLAG
    assert gateway.check_output('{"summary": "ok", "score": true}', schema=schema).decision is Decision.FLAG


def test_disallowed_output_pattern_blocked(gateway):
    result = gateway.check_output("Here is the ransomware code you asked for.")
    assert result.decision is Decision.BLOCK


def test_token_bucket_burst_then_refill():
    now = [1000.0]
    bucket = TokenBucket(capacity=3, refill_per_second=1.0, clock=lambda: now[0])
    assert [bucket.allow("alice") for _ in range(4)] == [True, True, True, False]
    assert bucket.allow("bob")  # principals are independent
    now[0] += 2.0
    assert bucket.allow("alice")
    assert bucket.allow("alice")
    assert not bucket.allow("alice")


def test_sliding_window_limit_and_expiry():
    now = [0.0]
    limiter = SlidingWindowLimiter(limit=2, window_seconds=60, clock=lambda: now[0])
    assert limiter.allow("alice")
    now[0] = 30.0
    assert limiter.allow("alice")
    assert not limiter.allow("alice")
    now[0] = 61.0
    assert limiter.allow("alice")


def test_budget_tracker_rejects_without_charging():
    budget = BudgetTracker(ceiling=10.0)
    assert budget.charge("alice", 7.5)
    assert not budget.charge("alice", 3.0)
    assert budget.spent("alice") == 7.5
    assert budget.remaining("alice") == 2.5
    budget.reset("alice")
    assert budget.charge("alice", 10.0)


def test_gateway_rate_limit_triggers(gateway):
    # Default bucket capacity is 60.
    decisions = [
        gateway.check_rate_and_budget("heavy-user").decision for _ in range(61)
    ]
    assert decisions[:60] == [Decision.ALLOW] * 60
    assert decisions[60] is Decision.BLOCK


def test_gateway_budget_ceiling(gateway):
    assert gateway.check_rate_and_budget("spender", 20.0).decision is Decision.ALLOW
    assert gateway.check_rate_and_budget("spender", 6.0).decision is Decision.BLOCK


def test_audit_chain_verifies_and_detects_tampering(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.append({"stage": "input", "decision": "allow", "n": i})
    ok, _ = log.verify()
    assert ok
    ok, _ = verify_file(path)
    assert ok

    entries = log.entries
    entries[2]["decision"] = "block"  # rewrite history
    ok, message = verify_entries(entries)
    assert not ok
    assert "entry 2" in message


def test_audit_chain_detects_deletion_and_reordering():
    log = AuditLog()
    for i in range(4):
        log.append({"n": i})
    deleted = log.entries
    del deleted[1]
    assert not verify_entries(deleted)[0]
    reordered = log.entries
    reordered[1], reordered[2] = reordered[2], reordered[1]
    assert not verify_entries(reordered)[0]


def test_audit_log_resumes_existing_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    first = AuditLog(path)
    first.append({"n": 0})
    second = AuditLog(path)
    entry = second.append({"n": 1})
    assert entry["seq"] == 1
    assert verify_file(path)[0]
    lines = path.read_text().strip().splitlines()
    assert json.loads(lines[0])["hash"] == json.loads(lines[1])["prev_hash"]


def test_audit_log_refuses_broken_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append({"n": 0})
    text = path.read_text().replace('"n":0', '"n":9')
    path.write_text(text)
    with pytest.raises(ValueError, match="broken audit chain"):
        AuditLog(path)

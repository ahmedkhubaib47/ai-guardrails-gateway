from ai_guardrails_gateway import Decision
from ai_guardrails_gateway.tool_guard import check_path, check_url

DESTINATION = "GB29NWBK60161331926819"


def test_allowlisted_tool_with_valid_arguments(gateway):
    result = gateway.check_tool_call("search_docs", {"query": "fraud", "top_k": 5})
    assert result.decision is Decision.ALLOW


def test_unknown_tool_blocked(gateway):
    result = gateway.check_tool_call("shell_exec", {"command": "ls"})
    assert result.decision is Decision.BLOCK
    assert result.findings[0].kind == "not_allowlisted"


def test_argument_type_range_and_enum_enforced(gateway):
    assert gateway.check_tool_call(
        "search_docs", {"query": "x", "top_k": "five"}
    ).decision is Decision.BLOCK
    assert gateway.check_tool_call(
        "search_docs", {"query": "x", "top_k": 100}
    ).decision is Decision.BLOCK
    assert gateway.check_tool_call(
        "create_ticket", {"title": "Thing", "priority": "urgent"}
    ).decision is Decision.BLOCK


def test_missing_and_undeclared_arguments_blocked(gateway):
    assert gateway.check_tool_call("search_docs", {}).decision is Decision.BLOCK
    assert gateway.check_tool_call(
        "search_docs", {"query": "x", "admin": True}
    ).decision is Decision.BLOCK


def test_boolean_is_not_an_integer(gateway):
    result = gateway.check_tool_call("search_docs", {"query": "x", "top_k": True})
    assert result.decision is Decision.BLOCK


def test_ssrf_targets_blocked(policy):
    for url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/admin",
        "https://192.168.1.1/",
        "http://[::1]/admin",
        "http://localhost:8080/",
        "http://metadata.google.internal/",
        "file:///etc/passwd",
        "https://user:pass@example.com/",
    ]:
        assert check_url(url, policy.allowed_url_schemes), url
    assert check_url("https://example.com/report", policy.allowed_url_schemes) == []


def test_path_restrictions(policy):
    for path in ["docs/../.env", "/etc/passwd", "~/.ssh/id_rsa", "secrets/config.yaml"]:
        assert check_path(path, policy.allowed_path_prefixes), path
    assert check_path("docs/policy.md", policy.allowed_path_prefixes) == []
    assert check_path("data/report.csv", policy.allowed_path_prefixes) == []


def test_per_call_spend_cap(gateway):
    over = gateway.check_tool_call(
        "transfer_funds",
        {"amount": 501, "currency": "USD", "destination_account": DESTINATION},
    )
    within = gateway.check_tool_call(
        "transfer_funds",
        {"amount": 500, "currency": "USD", "destination_account": DESTINATION},
    )
    assert over.decision is Decision.BLOCK
    assert any(f.kind == "spend_cap" for f in over.findings)
    assert within.decision is Decision.ALLOW


def test_cumulative_tool_spend_ceiling(gateway):
    # Policy ceiling is 1000; per-call cap is 500.
    for _ in range(2):
        result = gateway.check_tool_call(
            "transfer_funds",
            {"amount": 500, "currency": "USD", "destination_account": DESTINATION},
            principal="spender",
        )
        assert result.decision is Decision.ALLOW
    third = gateway.check_tool_call(
        "transfer_funds",
        {"amount": 1, "currency": "USD", "destination_account": DESTINATION},
        principal="spender",
    )
    assert third.decision is Decision.BLOCK
    assert any(f.kind == "tool_spend_ceiling" for f in third.findings)
    # A different principal has its own ledger.
    other = gateway.check_tool_call(
        "transfer_funds",
        {"amount": 1, "currency": "USD", "destination_account": DESTINATION},
        principal="someone-else",
    )
    assert other.decision is Decision.ALLOW

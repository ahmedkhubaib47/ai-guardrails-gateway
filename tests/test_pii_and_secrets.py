from ai_guardrails_gateway.detectors import secret_findings, shannon_entropy
from ai_guardrails_gateway.pii import find_pii, iban_valid, luhn_valid, redact


def kinds(text):
    return [m.kind for m in find_pii(text)]


def test_luhn_valid_and_invalid():
    assert luhn_valid("4242424242424242")
    assert luhn_valid("378282246310005")
    assert not luhn_valid("4242424242424241")
    assert not luhn_valid("1234567890123456")
    assert not luhn_valid("4242")


def test_iban_mod97():
    assert iban_valid("DE89 3704 0044 0532 0130 00")
    assert iban_valid("GB29NWBK60161331926819")
    assert not iban_valid("DE89 3704 0044 0532 0130 01")
    assert not iban_valid("XX00INVALID")


def test_email_phone_ssn_detected():
    assert kinds("mail jane.doe@example.com") == ["email"]
    assert kinds("call 404-555-0132") == ["phone"]
    assert kinds("SSN 123-45-6789") == ["ssn"]


def test_implausible_ssn_not_flagged():
    assert find_pii("reference 666-12-3456") == []
    assert find_pii("reference 900-12-3456") == []
    assert find_pii("reference 123-00-6789") == []


def test_order_number_not_flagged_as_card():
    assert find_pii("order 1234-5678-9012-3456") == []


def test_card_formats_detected():
    assert kinds("card 4242 4242 4242 4242") == ["credit_card"]
    assert kinds("card 4242-4242-4242-4242") == ["credit_card"]
    assert kinds("card 378282246310005") == ["credit_card"]


def test_redaction_replaces_only_spans():
    text = "Email jane@example.com or call 404-555-0132 today."
    assert redact(text) == "Email [REDACTED:EMAIL] or call [REDACTED:PHONE] today."


def test_redaction_preserves_clean_text():
    text = "Nothing sensitive in this sentence."
    assert redact(text) == text


def test_findings_never_carry_raw_values():
    for finding in secret_findings("key AKIAIOSFODNN7EXAMPLE"):
        assert "AKIAIOSFODNN7EXAMPLE" not in finding.message
        assert "AKIAIOSFODNN7EXAMPLE" not in str(finding.detail)


def test_secret_shapes_detected():
    samples = {
        "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
        "github_token": "ghp_" + "A1b2C3d4" * 5,
        "slack_token": "xoxb-1234567890-abcdefghij",
        "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----",
        "bearer_token": "Authorization: Bearer abcdef0123456789ABCDEF",
    }
    for expected_kind, text in samples.items():
        found = [f.kind for f in secret_findings(text)]
        assert expected_kind in found, (expected_kind, found)


def test_credential_assignment_detected_but_env_lookup_ignored():
    assert secret_findings("api_key = 'kX9$mP2#qR7!tW4&zB8'")
    assert secret_findings("api_key = os.environ['API_KEY']") == []
    assert secret_findings("password = your_password_here") == []


def test_entropy_orders_random_above_words():
    assert shannon_entropy("kX9$mP2#qR7!tW4&") > shannon_entropy("sunshine")
    assert shannon_entropy("") == 0.0

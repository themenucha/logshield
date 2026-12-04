import pytest

from logshield import LogShield

FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)


@pytest.mark.parametrize(
    "text,expected",
    [
        ("password=SuperSecret123", "password=[REDACTED_PASSWORD]"),
        ("password: SuperSecret123", "password: [REDACTED_PASSWORD]"),
        ("password => SuperSecret123", "password => [REDACTED_PASSWORD]"),
        ("Password=hunter2abc", "Password=[REDACTED_PASSWORD]"),
        ('password="SuperSecret123"', 'password="[REDACTED_PASSWORD]"'),
        ("API_KEY=secret-value-123", "API_KEY=[REDACTED_API_KEY]"),
        ("User email: john@example.com", "User email: j***@example.com"),
        ("Authorization: Bearer abc123456789", "Authorization: [REDACTED_TOKEN]"),
        ("X-API-Key: abcdef123456", "X-API-Key: [REDACTED_API_KEY]"),
        ("card 4111 1111 1111 1111 ok", "card [REDACTED_CREDIT_CARD] ok"),
        ("card 1234 5678 9012 3456 ok", "card 1234 5678 9012 3456 ok"),
        (f"token is {FAKE_JWT} end", "token is [REDACTED_TOKEN] end"),
        ("key sk_live_123456789abcdef end", "key [REDACTED_API_KEY] end"),
        ("key AKIAIOSFODNN7EXAMPLE end", "key [REDACTED_API_KEY] end"),
        ("token count is 5", "token count is 5"),
        ("the token expired yesterday", "the token expired yesterday"),
        ("hello world", "hello world"),
        ("", ""),
    ],
)
def test_redact_text(shield, text, expected):
    assert shield.redact(text) == expected


def test_private_key_block(shield):
    text = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----"
    assert shield.redact(f"key: {text} done") == "key: [REDACTED_PRIVATE_KEY] done"


def test_bearer_standalone(shield):
    assert shield.redact("Bearer abc123456789") == "Bearer [REDACTED_TOKEN]"


def test_global_replacement():
    s = LogShield(replacement="[REDACTED]")
    assert s.redact("password=abc12345") == "password=[REDACTED]"
    assert s.redact("mail john@example.com") == "mail [REDACTED]"


def test_per_category_replacement():
    from logshield.types import RedactionCategory

    s = LogShield(replacements={RedactionCategory.EMAIL: "<email>"}, mask_emails=False)
    assert s.redact("mail john@example.com") == "mail <email>"


def test_full_email_replacement_when_masking_off():
    s = LogShield(mask_emails=False)
    assert s.redact("mail john@example.com") == "mail [REDACTED_EMAIL]"


def test_disabled_categories():
    s = LogShield(redact_emails=False, redact_passwords=False)
    assert s.redact("password=abc12345 john@example.com") == "password=abc12345 john@example.com"


def test_disabled_shield_is_noop():
    s = LogShield(enabled=False)
    assert s.redact("password=abc12345") == "password=abc12345"


def test_phone_opt_in():
    assert LogShield().redact("call +1 555-123-4567") == "call +1 555-123-4567"
    s = LogShield(redact_phone_numbers=True)
    assert s.redact("call +1 555-123-4567") == "call [REDACTED_PHONE]"


def test_deterministic_and_idempotent(shield):
    once = shield.redact("password=abc12345 john@example.com")
    assert shield.redact(once) == once


def test_redact_with_result(shield):
    result = shield.redact_with_result("password=abc12345")
    assert result.value == "password=[REDACTED_PASSWORD]"
    assert result.count == 1
    assert result.was_redacted


def test_config_export_has_no_secret(shield):
    data = shield.config.to_dict()
    assert data["redact_emails"] is True
    assert "SuperSecret" not in str(data)


def test_invalid_config_raises():
    with pytest.raises(ValueError, match="max_depth"):
        LogShield(max_depth=0)
    with pytest.raises(ValueError, match="Unknown"):
        LogShield(not_a_real_option=True)  # type: ignore[call-arg]

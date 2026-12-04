"""Cover validation, modes, filters and edge paths."""

import pytest

from logshield import LogShield, LogShieldConfig, RegexRule
from logshield.detector import Detector
from logshield.exceptions import InvalidConfigurationError, InvalidRuleError
from logshield.logging_filter import LogShieldFilter
from logshield.patterns import normalize_field
from logshield.types import FieldMatchMode, RedactionCategory


def test_case_insensitive_mode():
    cfg = LogShieldConfig(field_match_mode=FieldMatchMode.CASE_INSENSITIVE)
    s = LogShield(config=cfg)
    assert s.redact_dict({"Password": "x"}) == {"Password": "[REDACTED_PASSWORD]"}
    assert s.redact_dict({"CustomerPassword": "x"}) == {"CustomerPassword": "x"}


def test_string_mode_coerced():
    cfg = LogShieldConfig(field_match_mode="exact")  # type: ignore[arg-type]
    assert cfg.field_match_mode is FieldMatchMode.EXACT


def test_invalid_mode():
    with pytest.raises(InvalidConfigurationError):
        LogShieldConfig(field_match_mode="nope")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"enabled": "yes"},
        {"max_depth": True},
        {"replacement": 123},
        {"replacements": {"password": "x"}},
        {"replacements": {RedactionCategory.EMAIL: 5}},
        {"sensitive_fields": [""]},
        {"excluded_fields": [None]},
        {"custom_rules": ["not-a-rule"]},
        {"max_depth": 101},
    ],
)
def test_invalid_configs(kwargs):
    with pytest.raises(InvalidConfigurationError):
        LogShieldConfig(**kwargs)  # type: ignore[arg-type]


def test_custom_rule_invalid():
    with pytest.raises(InvalidRuleError):
        RegexRule(name="x", pattern=123)  # type: ignore[arg-type]
    with pytest.raises(InvalidRuleError):
        RegexRule(name="x", pattern="a+", replacement=5)  # type: ignore[arg-type]
    with pytest.raises(InvalidRuleError):
        RegexRule(name="x", pattern="a+", enabled="yes")  # type: ignore[arg-type]


def test_excluded_and_exact():
    d = Detector(match_mode=FieldMatchMode.CASE_INSENSITIVE)
    assert d.category_for_field("PASSWORD") is RedactionCategory.PASSWORD
    assert d.is_sensitive_field("password")
    d2 = Detector(
        match_mode=FieldMatchMode.EXACT,
        excluded_normalized=frozenset({"password"}),
    )
    assert d2.category_for_field("Password") is None


def test_config_export_and_flags():
    cfg = LogShieldConfig(redact_tokens=False)
    assert cfg.category_enabled(RedactionCategory.TOKEN) is False
    assert cfg.category_enabled(RedactionCategory.PASSWORD) is True
    data = cfg.to_dict()
    assert data["redact_tokens"] is False
    assert data["field_match_mode"] == "normalized"


def test_logshield_config_both_config_and_kwargs():
    with pytest.raises(InvalidConfigurationError):
        LogShield(config=LogShieldConfig(), redact_emails=False)


def test_filter_class(capture):
    logger, records, _ = capture
    logger.addFilter(LogShieldFilter(LogShield()))
    logger.info("password=%s", "FilterSecret1")
    assert "FilterSecret1" not in records[0].getMessage()
    logger.filters.clear()


def test_private_key_redaction_in_dict(shield):
    out = shield.redact_dict(
        {"private_key": "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"}
    )
    assert out == {"private_key": "[REDACTED_PRIVATE_KEY]"}


def test_normalize_strips():
    assert normalize_field(" Client Secret ") == "clientsecret"


def test_unsupported_container_passthrough(shield):
    s = shield.redact({"tags": {"a", "b"}})
    assert set(s["tags"]) == {"a", "b"}
    wb = shield.redact(bytearray(b"password=abc12345"))
    assert wb == bytearray(b"password=[REDACTED_PASSWORD]")
    assert shield.redact(b"\xff\xfe binary") == b"\xff\xfe binary"


def test_strict_and_depth(shield):
    assert LogShield(strict_mode=True).redact("password=x12345") == "password=[REDACTED_PASSWORD]"

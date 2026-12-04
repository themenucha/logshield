import pytest

from logshield import LogShield, RegexRule
from logshield.exceptions import InvalidRuleError


def test_custom_rule():
    s = LogShield(
        custom_rules=[
            RegexRule(name="cust", pattern=r"CUST-[0-9]{8}", replacement="[REDACTED_CUSTOMER_ID]")
        ]
    )
    assert s.redact("id CUST-12345678 ok") == "id [REDACTED_CUSTOMER_ID] ok"


def test_custom_rule_group_only():
    s = LogShield(
        custom_rules=[
            RegexRule(name="acct", pattern=r"acct=([A-Z0-9]+)", replacement="[REDACTED_ACCT]")
        ]
    )
    assert s.redact("acct=ABC123 rest") == "acct=[REDACTED_ACCT] rest"


def test_disabled_rule_not_applied():
    s = LogShield(custom_rules=[RegexRule(name="c", pattern=r"CUST-[0-9]{8}", enabled=False)])
    assert s.redact("CUST-12345678") == "CUST-12345678"


def test_duplicate_rule_names_rejected():
    with pytest.raises(ValueError, match="Duplicate"):
        LogShield(
            custom_rules=[
                RegexRule(name="dup", pattern=r"a+"),
                RegexRule(name="dup", pattern=r"b+"),
            ]
        )


@pytest.mark.parametrize("pattern", ["[unclosed", "(a+)+", "x" * 2000])
def test_invalid_rules_rejected(pattern):
    with pytest.raises(InvalidRuleError):
        RegexRule(name="bad", pattern=pattern)


def test_invalid_rule_name():
    with pytest.raises(InvalidRuleError):
        RegexRule(name="bad name!", pattern=r"a+")

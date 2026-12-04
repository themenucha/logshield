import pytest

from logshield import LogShield, LogShieldConfig
from logshield.detector import Detector
from logshield.patterns import normalize_field
from logshield.types import FieldMatchMode, RedactionCategory


@pytest.mark.parametrize(
    "name,expected",
    [
        ("password", RedactionCategory.PASSWORD),
        ("PASSWORD", RedactionCategory.PASSWORD),
        ("Password", RedactionCategory.PASSWORD),
        ("api_key", RedactionCategory.API_KEY),
        ("apiKey", RedactionCategory.API_KEY),
        ("API-KEY", RedactionCategory.API_KEY),
        ("access_token", RedactionCategory.TOKEN),
        ("refreshToken", RedactionCategory.TOKEN),
        ("client_secret", RedactionCategory.SECRET),
        ("Authorization", RedactionCategory.TOKEN),
        ("x-api-key", RedactionCategory.API_KEY),
        ("private_key", RedactionCategory.PRIVATE_KEY),
        ("customer_password", RedactionCategory.PASSWORD),
        ("username", None),
        ("email_address", None),
        ("token_count", None),
        ("count", None),
    ],
)
def test_category_for_field(name, expected):
    d = Detector()
    assert d.category_for_field(name) == expected


def test_normalize_field():
    assert normalize_field("Api_Key") == "apikey"
    assert normalize_field("X-API-Key") == "xapikey"


def test_custom_and_excluded_fields():
    cfg = LogShieldConfig(
        sensitive_fields=["customer_password", "internal_secret"],
        excluded_fields=["password_hint"],
    )
    s = LogShield(config=cfg)
    assert s.redact_dict({"customer_password": "x123", "internal_secret": "y123"}) == {
        "customer_password": "[REDACTED_PASSWORD]",
        "internal_secret": "[REDACTED_SECRET]",
    }
    # password_hint would affix-match password; exclusion wins.
    assert s.redact_dict({"password_hint": "visible"}) == {"password_hint": "visible"}


def test_exact_match_mode():
    cfg = LogShieldConfig(field_match_mode=FieldMatchMode.EXACT)
    s = LogShield(config=cfg)
    assert s.redact_dict({"password": "abc123"}) == {"password": "[REDACTED_PASSWORD]"}
    assert s.redact_dict({"Password": "abc123"}) == {"Password": "abc123"}


def test_non_string_field_name():
    d = Detector()
    assert d.category_for_field(123) is None
    assert d.category_for_field(None) is None

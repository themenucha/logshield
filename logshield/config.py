"""Configuration for LogShield."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .exceptions import InvalidConfigurationError
from .patterns import DEFAULT_REPLACEMENTS
from .rules import RegexRule
from .types import FieldMatchMode, RedactionCategory


@dataclass
class LogShieldConfig:
    """Reusable, validated configuration for one or more shields.

    Args:
        enabled: Master switch. When False, redaction is a no-op.
        redact_passwords / redact_api_keys / redact_tokens /
        redact_secrets / redact_private_keys / redact_emails /
        redact_credit_cards: Per-category switches.
        redact_phone_numbers: Off by default (high false-positive rate).
        strict_mode: When True, bare string arguments to log calls are
            also checked for field-style assignments more aggressively
            (currently: quoted values and longer unquoted values).
        replacement: Global replacement overriding every category.
        replacements: Per-category replacement overrides.
        sensitive_fields: Extra field names treated as secrets.
        excluded_fields: Field names never treated as secrets.
        custom_rules: Extra :class:`RegexRule` objects.
        max_depth: Maximum recursion depth for structured data.
        mask_emails: Partially mask emails (``j***@example.com``)
            instead of fully replacing them.
        field_match_mode: How dict keys are matched (see enum).
        allow_field Affix matching: normalised suffix/prefix matching,
            e.g. ``customer_password`` matches ``password``.
    """

    enabled: bool = True
    redact_passwords: bool = True
    redact_api_keys: bool = True
    redact_tokens: bool = True
    redact_secrets: bool = True
    redact_private_keys: bool = True
    redact_emails: bool = True
    redact_credit_cards: bool = True
    redact_phone_numbers: bool = False
    strict_mode: bool = False
    replacement: str | None = None
    replacements: dict[RedactionCategory, str] = field(default_factory=dict)
    sensitive_fields: list[str] = field(default_factory=list)
    excluded_fields: list[str] = field(default_factory=list)
    custom_rules: list[RegexRule] = field(default_factory=list)
    max_depth: int = 10
    mask_emails: bool = True
    field_match_mode: FieldMatchMode = FieldMatchMode.NORMALIZED
    allow_affix_matching: bool = True

    def __post_init__(self) -> None:
        for name in (
            "enabled",
            "redact_passwords",
            "redact_api_keys",
            "redact_tokens",
            "redact_secrets",
            "redact_private_keys",
            "redact_emails",
            "redact_credit_cards",
            "redact_phone_numbers",
            "strict_mode",
            "mask_emails",
            "allow_affix_matching",
        ):
            if not isinstance(getattr(self, name), bool):
                raise InvalidConfigurationError(f"Config option '{name}' must be a bool")
        if self.replacement is not None and not isinstance(self.replacement, str):
            raise InvalidConfigurationError("Config option 'replacement' must be a string or None")
        if not isinstance(self.max_depth, int) or isinstance(self.max_depth, bool):
            raise InvalidConfigurationError("Config option 'max_depth' must be an int")
        if not 1 <= self.max_depth <= 100:
            raise InvalidConfigurationError("Config option 'max_depth' must be between 1 and 100")
        if not isinstance(self.field_match_mode, FieldMatchMode):
            try:
                self.field_match_mode = FieldMatchMode(self.field_match_mode)
            except Exception:
                raise InvalidConfigurationError(
                    "Config option 'field_match_mode' must be a FieldMatchMode"
                ) from None
        for key, val in self.replacements.items():
            if not isinstance(key, RedactionCategory) or not isinstance(val, str):
                raise InvalidConfigurationError(
                    "Config option 'replacements' must map RedactionCategory -> str"
                )
        for name in self.sensitive_fields:
            if not isinstance(name, str) or not name.strip():
                raise InvalidConfigurationError(
                    "Entries in 'sensitive_fields' must be non-empty strings"
                )
        for name in self.excluded_fields:
            if not isinstance(name, str) or not name.strip():
                raise InvalidConfigurationError(
                    "Entries in 'excluded_fields' must be non-empty strings"
                )
        seen: set[str] = set()
        for rule in self.custom_rules:
            if not isinstance(rule, RegexRule):
                raise InvalidConfigurationError(
                    "'custom_rules' entries must be RegexRule instances"
                )
            if rule.name in seen:
                raise InvalidConfigurationError(f"Duplicate custom rule name: '{rule.name}'")
            seen.add(rule.name)

    # -- helpers ---------------------------------------------------------
    def category_enabled(self, category: RedactionCategory) -> bool:
        if not self.enabled:
            return False
        return {
            RedactionCategory.PASSWORD: self.redact_passwords,
            RedactionCategory.API_KEY: self.redact_api_keys,
            RedactionCategory.TOKEN: self.redact_tokens,
            RedactionCategory.SECRET: self.redact_secrets,
            RedactionCategory.PRIVATE_KEY: self.redact_private_keys,
            RedactionCategory.EMAIL: self.redact_emails,
            RedactionCategory.CREDIT_CARD: self.redact_credit_cards,
            RedactionCategory.PHONE: self.redact_phone_numbers,
            RedactionCategory.CUSTOM: True,
            RedactionCategory.GENERIC: True,
        }[category]

    def replacement_for(self, category: RedactionCategory) -> str:
        if self.replacement is not None:
            return self.replacement
        if category in self.replacements:
            return self.replacements[category]
        return DEFAULT_REPLACEMENTS[category]

    def to_dict(self) -> dict[str, Any]:
        """Export configuration as plain data (contains no secrets)."""
        return {
            "enabled": self.enabled,
            "redact_passwords": self.redact_passwords,
            "redact_api_keys": self.redact_api_keys,
            "redact_tokens": self.redact_tokens,
            "redact_secrets": self.redact_secrets,
            "redact_private_keys": self.redact_private_keys,
            "redact_emails": self.redact_emails,
            "redact_credit_cards": self.redact_credit_cards,
            "redact_phone_numbers": self.redact_phone_numbers,
            "strict_mode": self.strict_mode,
            "replacement": self.replacement,
            "replacements": {k.value: v for k, v in self.replacements.items()},
            "sensitive_fields": list(self.sensitive_fields),
            "excluded_fields": list(self.excluded_fields),
            "custom_rules": [
                {
                    "name": r.name,
                    "pattern": r.pattern,
                    "replacement": r.replacement,
                    "enabled": r.enabled,
                    "category": r.category.value,
                }
                for r in self.custom_rules
            ],
            "max_depth": self.max_depth,
            "mask_emails": self.mask_emails,
            "field_match_mode": self.field_match_mode.value,
            "allow_affix_matching": self.allow_affix_matching,
        }

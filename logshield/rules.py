"""Custom regex detection rules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from re import Pattern

from .exceptions import InvalidRuleError
from .types import RedactionCategory

_MAX_PATTERN_LENGTH = 1000
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
# Heuristic ReDoS guard: a quantified group that itself contains a
# quantifier, e.g. ``(a+)+``, ``(.*)*``, ``(\w+\s?)*``.
_NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*]|\{)")


def validate_pattern(pattern: str, *, rule_name: str = "<unknown>") -> Pattern[str]:
    """Compile ``pattern`` or raise :class:`InvalidRuleError`.

    The error message contains the rule name only, never log data.
    """
    if not isinstance(pattern, str) or not pattern:
        raise InvalidRuleError(f"Rule '{rule_name}': pattern must be a non-empty string")
    if len(pattern) > _MAX_PATTERN_LENGTH:
        raise InvalidRuleError(
            f"Rule '{rule_name}': pattern exceeds {_MAX_PATTERN_LENGTH} characters"
        )
    if _NESTED_QUANTIFIER_RE.search(pattern):
        raise InvalidRuleError(
            f"Rule '{rule_name}': pattern contains a nested quantifier "
            "which risks catastrophic backtracking"
        )
    try:
        return re.compile(pattern)
    except re.error as exc:
        # ``exc.msg`` describes the pattern syntax, not user log data.
        raise InvalidRuleError(f"Rule '{rule_name}': invalid regex: {exc.msg}") from None


@dataclass(frozen=True)
class RegexRule:
    """A user-defined detection rule.

    Args:
        name: Unique, stable identifier (letters, digits, ``_-.``).
        pattern: Regular expression. If it contains capture groups,
            only group 1 is replaced; otherwise the whole match is
            replaced.
        replacement: Text substituted for the matched secret.
        enabled: Disabled rules are validated but never applied.
        category: Category reported for matches of this rule.
    """

    name: str
    pattern: str
    replacement: str = "[REDACTED]"
    enabled: bool = True
    category: RedactionCategory = RedactionCategory.CUSTOM
    _compiled: Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _NAME_RE.match(self.name):
            raise InvalidRuleError(
                "Rule name must be non-empty and contain only letters, digits, '_', '-' or '.'"
            )
        if not isinstance(self.replacement, str):
            raise InvalidRuleError(f"Rule '{self.name}': replacement must be a string")
        if not isinstance(self.enabled, bool):
            raise InvalidRuleError(f"Rule '{self.name}': enabled must be a bool")
        compiled = validate_pattern(self.pattern, rule_name=self.name)
        object.__setattr__(self, "_compiled", compiled)

    @property
    def compiled(self) -> Pattern[str]:
        return self._compiled

"""Shared types for LogShield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RedactionCategory(str, Enum):
    """Category of sensitive data that was redacted."""

    PASSWORD = "password"
    API_KEY = "api_key"
    TOKEN = "token"
    EMAIL = "email"
    CREDIT_CARD = "credit_card"
    PHONE = "phone"
    PRIVATE_KEY = "private_key"
    SECRET = "secret"
    CUSTOM = "custom"
    GENERIC = "generic"


class FieldMatchMode(str, Enum):
    """How dictionary keys / field names are matched against sensitive names."""

    EXACT = "exact"
    CASE_INSENSITIVE = "case_insensitive"
    NORMALIZED = "normalized"


@dataclass
class RedactionResult:
    """Detailed result of a redaction operation.

    ``value`` holds the redacted copy (same type as the input where
    practical), ``count`` is the number of replacements made and
    ``categories`` lists the distinct categories that matched.
    """

    value: Any
    count: int = 0
    categories: tuple[RedactionCategory, ...] = field(default_factory=tuple)

    @property
    def was_redacted(self) -> bool:
        return self.count > 0

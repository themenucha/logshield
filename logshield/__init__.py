"""LogShield — automatic sensitive-data redaction for Python logging.

Protect your Python application logs from accidentally exposing
sensitive information. Detection is best-effort; see the security
documentation for limitations.
"""

from .config import LogShieldConfig
from .core import LogShield
from .exceptions import InvalidConfigurationError, InvalidRuleError, LogShieldError
from .logging_filter import LogShieldFilter
from .rules import RegexRule
from .types import FieldMatchMode, RedactionCategory, RedactionResult

__version__ = "0.1.0"

__all__ = [
    "LogShield",
    "LogShieldConfig",
    "LogShieldError",
    "InvalidConfigurationError",
    "InvalidRuleError",
    "RegexRule",
    "RedactionResult",
    "RedactionCategory",
    "FieldMatchMode",
    "LogShieldFilter",
    "__version__",
]

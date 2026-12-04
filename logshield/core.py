"""Public :class:`LogShield` facade."""

from __future__ import annotations

import threading
from typing import Any

from .config import LogShieldConfig
from .exceptions import InvalidConfigurationError
from .redactor import RedactionEngine
from .types import RedactionResult

_CONFIG_KEYS = frozenset(
    {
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
        "replacement",
        "replacements",
        "sensitive_fields",
        "excluded_fields",
        "custom_rules",
        "max_depth",
        "mask_emails",
        "field_match_mode",
        "allow_affix_matching",
    }
)


class LogShield:
    """Automatic sensitive-data redaction for Python logging.

    Example:
        >>> shield = LogShield()
        >>> shield.install()
        >>> shield.redact("password=SuperSecret123")
        'password=[REDACTED_PASSWORD]'

    Args:
        config: A reusable :class:`LogShieldConfig`. Mutually exclusive
            with keyword overrides.
        **kwargs: Any :class:`LogShieldConfig` field, e.g.
            ``redact_emails=True`` or ``sensitive_fields=[...]``.
    """

    def __init__(
        self,
        config: LogShieldConfig | None = None,
        **kwargs: Any,
    ) -> None:
        if config is not None and kwargs:
            raise InvalidConfigurationError("Pass either 'config' or keyword options, not both")
        if config is not None and not isinstance(config, LogShieldConfig):
            raise InvalidConfigurationError("'config' must be a LogShieldConfig")
        unknown = set(kwargs) - _CONFIG_KEYS
        if unknown:
            # Names only; never echo values which could be secrets.
            raise InvalidConfigurationError(
                f"Unknown LogShield option(s): {', '.join(sorted(unknown))}"
            )
        self._config = config if config is not None else LogShieldConfig(**kwargs)
        self._engine = RedactionEngine(self._config)
        self._installed = False
        self._lock = threading.Lock()

    # -- properties ------------------------------------------------------
    @property
    def config(self) -> LogShieldConfig:
        return self._config

    @property
    def engine(self) -> RedactionEngine:
        return self._engine

    @property
    def installed(self) -> bool:
        return self._installed

    # -- logging integration ---------------------------------------------
    def install(self) -> LogShield:
        """Install record-factory redaction. Safe to call repeatedly."""
        from .logging_integration import register

        with self._lock:
            if not self._installed:
                register(self)
                self._installed = True
        return self

    def uninstall(self) -> LogShield:
        """Remove this shield. Restores the prior factory if last."""
        from .logging_integration import unregister

        with self._lock:
            if self._installed:
                unregister(self)
                self._installed = False
        return self

    def __enter__(self) -> LogShield:
        return self.install()

    def __exit__(self, *exc: Any) -> None:
        self.uninstall()

    # -- direct redaction --------------------------------------------------
    def redact(self, value: Any) -> Any:
        """Redact ``value`` (str, dict, list, tuple, ...) and return a copy.

        Strings return strings; containers return redacted copies of
        the same container type where practical.
        """
        return self._engine.redact_value(value)

    def redact_with_result(self, value: Any) -> RedactionResult:
        """Like :meth:`redact` but also returns count/categories."""
        return self._engine.redact_with_result(value)

    def redact_text(self, text: str) -> str:
        """Redact sensitive data in a plain string."""
        if not isinstance(text, str):
            raise TypeError("redact_text() requires a str")
        return self._engine.redact_text(text)

    def redact_dict(self, data: dict[Any, Any]) -> dict[Any, Any]:
        """Redact a dictionary (recursively) and return a copy."""
        if not isinstance(data, dict):
            raise TypeError("redact_dict() requires a dict")
        result: dict[Any, Any] = self._engine.redact_value(data)
        return result

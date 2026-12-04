"""LogShield exceptions and exception/traceback sanitisation.

Error messages raised by LogShield never embed user-supplied secret
values. Only field/rule *names* and structural information are
included so diagnostics cannot leak redacted content.
"""

from __future__ import annotations

import traceback
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from .redactor import RedactionEngine


class LogShieldError(Exception):
    """Base class for all LogShield errors."""


class InvalidConfigurationError(LogShieldError, ValueError):
    """Raised when a :class:`LogShieldConfig` is invalid."""


class InvalidRuleError(InvalidConfigurationError):
    """Raised when a custom :class:`RegexRule` is invalid."""


def _sanitize_exception(
    engine: RedactionEngine,
    exc: BaseException,
    *,
    seen: set[int],
    depth: int = 0,
) -> BaseException:
    """Return a redacted copy of ``exc`` (original is never mutated)."""
    if id(exc) in seen or depth > 10:
        return Exception("[REDACTED_EXCEPTION_CHAIN]")
    seen = seen | {id(exc)}
    redacted_msg = engine.redact_text(str(exc))
    # Also redact each arg individually for non-string args.
    new_args: list[Any] = []
    for arg in exc.args:
        if isinstance(arg, str):
            new_args.append(engine.redact_text(arg))
        else:
            new_args.append(engine.redact_value(arg))
    if not new_args:
        new_args = [redacted_msg] if redacted_msg else []
    try:
        clone: BaseException = type(exc)(*new_args)
    except Exception:
        clone = Exception(*[str(a) for a in new_args])
    # Preserve a redacted copy of __dict__ where practical.
    try:
        for k, v in vars(exc).items():
            if k in ("__cause__", "__context__", "__traceback__", "__notes__"):
                continue
            try:
                vars(clone)[k] = engine.redact_value(v)
            except Exception:
                pass
    except Exception:
        pass
    clone.__suppress_context__ = exc.__suppress_context__
    if exc.__cause__ is not None:
        clone.__cause__ = _sanitize_exception(engine, exc.__cause__, seen=seen, depth=depth + 1)
    if exc.__context__ is not None:
        clone.__context__ = _sanitize_exception(engine, exc.__context__, seen=seen, depth=depth + 1)
    notes = getattr(exc, "__notes__", None)
    if notes:
        try:
            clone.__notes__ = [engine.redact_text(str(n)) for n in notes]  # type: ignore[attr-defined]
        except Exception:
            pass
    return clone


def sanitize_exc_info(
    engine: RedactionEngine,
    exc_info: Any,
) -> Any:
    """Return a sanitised copy of a ``sys.exc_info()`` tuple."""
    if not exc_info or exc_info[0] is None or exc_info[1] is None:
        return exc_info
    exc_type, exc_value, tb = exc_info
    sanitized = _sanitize_exception(engine, exc_value, seen=set())
    return (exc_type, sanitized, tb)


def format_sanitized_traceback(engine: RedactionEngine, exc_info: Any) -> str:
    """Format ``exc_info`` as a traceback string with secrets redacted."""
    sanitized = sanitize_exc_info(engine, exc_info)
    try:
        text = "".join(traceback.format_exception(*sanitized))
    except Exception:
        text = "".join(traceback.format_exception(*exc_info)) if exc_info else ""
    return engine.redact_text(text)

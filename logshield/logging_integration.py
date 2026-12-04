"""Record-factory based integration with :mod:`logging`.

A filter attached to a single handler cannot protect other handlers,
so LogShield sanitises the :class:`logging.LogRecord` at creation
time via ``logging.setLogRecordFactory``. The previous factory
(possibly custom, from another library) is always called first and
is restored on uninstall when no shields remain installed.
"""

from __future__ import annotations

import logging
import re
import threading
import traceback
from typing import TYPE_CHECKING, Any

from .exceptions import format_sanitized_traceback, sanitize_exc_info
from .types import RedactionCategory

if TYPE_CHECKING:  # pragma: no cover
    from .core import LogShield

_lock = threading.RLock()
_installed: list[LogShield] = []
_original_factory: Any = None
_our_factory: Any = None

_STANDARD_ATTRS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "asctime",
        "taskName",
    }
)

_FIELD_PLACEHOLDER_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|passphrase|secret|client_secret|client-secret"
    r"|api_key|api-key|apikey|access_token|access-token|refresh_token"
    r"|auth_token|bearer_token|private_key|secret_key|authorization"
    r"|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|token)"
    r"(\s*(?::|=>|=)\s*)"
    r"(%(?:\([^)]+\))?[#0\- +]*\d*(?:\.\d+)?[diouxXeEfFgGcrsa%]"
    r"|\{[^{}]*\})"
)


def _placeholder_categories(msg: str, engine: Any) -> list[RedactionCategory | None]:
    cats: list[RedactionCategory | None] = []
    for m in _FIELD_PLACEHOLDER_RE.finditer(msg):
        token = m.group(3)
        if token == "%%":
            continue
        cats.append(engine.detector.category_for_field(m.group(1)))
    return cats


def _placeholder_tokens(msg: str) -> list[str]:
    return [m.group(3) for m in _FIELD_PLACEHOLDER_RE.finditer(msg) if m.group(3) != "%%"]


def sanitize_record(record: logging.LogRecord, shield: LogShield) -> logging.LogRecord:
    """Redact sensitive data in ``record`` in place and return it.

    Container arguments and extra attributes are replaced with
    redacted copies; application-owned objects are not mutated.
    """
    engine = shield.engine
    config = shield.config
    if not config.enabled:
        return record
    try:
        _sanitize_record(record, engine, config)
    except Exception:
        # A logging library must never crash the application logger.
        # Fall back to best-effort message redaction without leaking:
        try:
            if isinstance(record.msg, str):
                record.msg = engine.redact_text(record.msg)
            record.args = ()
            record.exc_text = None
            record.exc_info = None
            record.stack_info = None
        except Exception:
            pass
    return record


def _sanitize_record(record: logging.LogRecord, engine: Any, config: Any) -> None:
    msg = record.msg
    args = record.args

    # --- args (positional / mapping) -----------------------------------
    placeholder_cats: list[RedactionCategory | None] = []
    placeholder_tokens: list[str] = []
    if isinstance(msg, str):
        placeholder_cats = _placeholder_categories(msg, engine)
        placeholder_tokens = _placeholder_tokens(msg)

    if args:
        if isinstance(args, dict):
            record.args = engine.redact_value(args)
        elif isinstance(args, tuple):
            new_args: list[Any] = []
            for idx, arg in enumerate(args):
                cat = placeholder_cats[idx] if idx < len(placeholder_cats) else None
                token = placeholder_tokens[idx] if idx < len(placeholder_tokens) else ""
                is_text_placeholder = (
                    token == "" or token.endswith(("s", "r", "a")) or token.startswith("{")
                )
                # A standalone-pattern hit on the value itself (e.g.
                # an ``sk_live_`` key) wins over the field category.
                standalone = engine.redact_value(arg) if isinstance(arg, (str, bytes)) else arg
                if isinstance(arg, (str, bytes)) and standalone != arg:
                    new_args.append(standalone)
                elif (
                    cat is not None
                    and config.category_enabled(cat)
                    and is_text_placeholder
                    and isinstance(arg, (str, bytes))
                ):
                    new_args.append(config.replacement_for(cat))
                elif cat is not None and config.category_enabled(cat) and isinstance(arg, str):
                    new_args.append(config.replacement_for(cat))
                else:
                    new_args.append(engine.redact_value(arg))
            record.args = tuple(new_args)
        else:
            record.args = engine.redact_value(args)

    # --- msg -------------------------------------------------------------
    if isinstance(msg, str):
        record.msg = engine.redact_text(msg)
    elif msg is not None:
        record.msg = engine.redact_value(msg)

    # --- exception info --------------------------------------------------
    if getattr(record, "exc_info", None):
        sanitized = sanitize_exc_info(engine, record.exc_info)
        record.exc_info = sanitized
        try:
            record.exc_text = "".join(traceback.format_exception(*sanitized))
            record.exc_text = engine.redact_text(record.exc_text)
        except Exception:
            record.exc_text = format_sanitized_traceback(engine, sanitized)
    elif getattr(record, "exc_text", None):
        record.exc_text = engine.redact_text(record.exc_text)

    if getattr(record, "stack_info", None):
        record.stack_info = engine.redact_text(record.stack_info)

    # --- extra attributes ------------------------------------------------
    for key in list(vars(record).keys()):
        if key in _STANDARD_ATTRS:
            if key == "message" and isinstance(record.__dict__.get(key), str):
                record.__dict__[key] = engine.redact_text(record.__dict__[key])
            continue
        try:
            cat = engine.detector.category_for_field(key)
            value = record.__dict__[key]
            if cat is not None and config.category_enabled(cat) and value not in (None, ""):
                record.__dict__[key] = config.replacement_for(cat)
            else:
                record.__dict__[key] = engine.redact_value(value)
        except Exception:
            record.__dict__[key] = "[UNREDACTABLE]"


class _ShieldLogRecord(logging.LogRecord):
    """LogRecord that re-sanitises on first ``getMessage()``.

    ``Logger.makeRecord`` applies ``extra=`` attributes *after* the
    record factory returns, so factory-time sanitisation cannot see
    them. Every standard formatter calls ``getMessage()`` before
    reading any other attribute, so sanitising there (idempotently)
    covers ``extra`` before emission.
    """

    def getMessage(self) -> str:  # noqa: N802 (stdlib name)
        if self.__dict__.pop("_logshield_pending", False):
            with _lock:
                shields = list(_installed)
            for shield in shields:
                sanitize_record(self, shield)
        return super().getMessage()


def _make_factory(previous: Any) -> Any:
    def factory(*f_args: Any, **f_kwargs: Any) -> logging.LogRecord:
        record: logging.LogRecord = previous(*f_args, **f_kwargs)
        with _lock:
            shields = list(_installed)
        for shield in shields:
            sanitize_record(record, shield)
        if type(record) is logging.LogRecord:
            record.__class__ = _ShieldLogRecord
            record.__dict__["_logshield_pending"] = True
        return record

    factory.__logshield_wrapper__ = True  # type: ignore[attr-defined]
    return factory


def _ensure_factory_locked() -> None:
    global _original_factory, _our_factory
    current = logging.getLogRecordFactory()
    if _our_factory is not None and current is _our_factory:
        return
    if getattr(current, "__logshield_wrapper__", False):
        # Already wrapped (e.g. re-import); adopt it.
        _our_factory = current
        return
    _original_factory = current
    _our_factory = _make_factory(current)
    logging.setLogRecordFactory(_our_factory)


def register(shield: LogShield) -> None:
    with _lock:
        if not any(s is shield for s in _installed):
            _installed.append(shield)
        _ensure_factory_locked()


def unregister(shield: LogShield) -> None:
    global _original_factory, _our_factory
    with _lock:
        _installed[:] = [s for s in _installed if s is not shield]
        if _installed:
            return
        # Restore previous factory only if ours is still current; if
        # another library wrapped us afterwards, leave the chain alone
        # (our factory will simply find no shields installed).
        if _our_factory is not None and logging.getLogRecordFactory() is _our_factory:
            logging.setLogRecordFactory(_original_factory)
        _original_factory = None
        _our_factory = None


def installed_shields() -> tuple[LogShield, ...]:
    with _lock:
        return tuple(_installed)

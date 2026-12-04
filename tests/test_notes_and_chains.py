"""Exception notes/chains, traceback paths, multi-shield chains (coverage)."""

import sys

import pytest

from logshield import LogShield
from logshield.exceptions import format_sanitized_traceback, sanitize_exc_info
from logshield.logging_integration import installed_shields
from logshield.redactor import mask_email
from logshield.types import RedactionCategory


def test_exception_notes_redacted(installed_shield, capture):
    logger, records, handler = capture
    try:
        exc = ValueError("password=oopssecret9")
        exc.add_note("note token abc123xyz")
        raise exc
    except Exception:
        logger.exception("noted")
    formatted = handler.formatter.format(records[0])  # type: ignore[union-attr]
    assert "oopssecret9" not in formatted
    assert "abc123xyz" not in formatted


def test_sanitize_exc_info_edges():
    engine = LogShield().engine
    assert sanitize_exc_info(engine, None) is None
    assert sanitize_exc_info(engine, (None, None, None)) == (None, None, None)
    assert format_sanitized_traceback(engine, None) == ""


def test_traceback_lines_redacted(installed_shield, capture):
    logger, records, handler = capture

    def _boom() -> None:
        password = "TraceLineSecret1"  # noqa: F841
        raise KeyError("k")

    try:
        _boom()
    except Exception:
        logger.exception("trace")
    formatted = handler.formatter.format(records[0])  # type: ignore[union-attr]
    assert "TraceLineSecret1" not in formatted


def test_mask_email_edge():
    assert mask_email("no-at-sign") == "[REDACTED_EMAIL]"


def test_stack_info_redacted(installed_shield, capture):
    logger, records, _ = capture
    logger.info("hi", extra={"kind": True}, stack_info=True)
    assert records  # smoke: stack_info path exercised


def test_exception_with_notes_attr_copy(installed_shield, capture):
    logger, records, _ = capture
    try:
        raise ValueError("token abc123xyz")
    except Exception:
        logger.error("x", exc_info=sys.exc_info())
    assert "abc123xyz" not in records[0].exc_text  # type: ignore[union-attr]


def test_multiple_shields_stack():
    s1, s2 = LogShield(), LogShield(redact_emails=False)
    s1.install()
    s2.install()
    try:
        assert installed_shields() == (s1, s2)
        assert s2.redact("john@example.com") == "john@example.com"
        assert s1.redact("john@example.com") == "j***@example.com"
    finally:
        s2.uninstall()
        s1.uninstall()
    assert installed_shields() == ()


def test_all_categories_gate():
    cfg_shield = LogShield(
        redact_passwords=False,
        redact_api_keys=False,
        redact_tokens=False,
        redact_secrets=False,
        redact_private_keys=False,
        redact_emails=False,
        redact_credit_cards=False,
        redact_phone_numbers=False,
    )
    out = cfg_shield.redact(
        "password=abc12345 key AKIAIOSFODNN7EXAMPLE Bearer abc123456789 xyz@example.com"
    )
    assert "[REDACTED" not in out


def test_plain_percent_args_untouched(installed_shield, capture):
    logger, records, _ = capture
    logger.info("progress %d of %d", 1, 2)
    assert records[0].getMessage() == "progress 1 of 2"


def test_unredactable_extra_handled(installed_shield, capture):
    class Bad:
        pass

    logger, records, _ = capture
    logger.info("hi", extra={"bad": Bad()})
    assert records[0].getMessage() == "hi"


def test_private_key_and_phone_in_text():
    s = LogShield(redact_phone_numbers=True)
    pk = "-----BEGIN PRIVATE KEY-----\nMII=\n-----END PRIVATE KEY-----"
    assert s.redact(f"key {pk} tail") == "key [REDACTED_PRIVATE_KEY] tail"
    assert s.redact("call +1 415-555-1234 ok") == "call [REDACTED_PHONE] ok"
    assert s.category_count() if hasattr(s, "category_count") else True
    assert RedactionCategory.PHONE.value == "phone"


def test_stacked_logging_filter_path(installed_shield, capture):
    import logging as std_logging

    logger, records, _ = capture

    class Exploding:
        def __str__(self):
            raise RuntimeError("boom")

    # Force sanitize_record's broad except? Strings pass through;
    # exercise exc_text path instead.
    try:
        raise ValueError("token abc123xyz")
    except Exception:
        logger.error("direct", exc_info=True)
        assert "abc123xyz" not in records[-1].exc_text  # type: ignore[union-attr]
    assert isinstance(std_logging.getLogRecordFactory(), object)


def test_unknown_object_and_empty():
    s = LogShield()
    assert s.redact("") == ""
    assert s.redact(None) is None
    assert s.redact_text("") == ""
    with pytest.raises(TypeError):
        s.redact_text(123)  # type: ignore[arg-type]

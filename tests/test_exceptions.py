def test_exception_message_redacted(installed_shield, capture):
    logger, records, handler = capture
    try:
        raise ValueError("Failed authentication with token abc123xyz")
    except Exception:
        logger.exception("Request failed")
    (record,) = records
    formatted = handler.formatter.format(record)  # type: ignore[union-attr]
    assert "abc123xyz" not in formatted
    assert "[REDACTED_TOKEN]" in formatted
    assert "Request failed" in formatted
    assert "ValueError" in formatted


def test_original_exception_not_mutated(installed_shield, capture):
    logger, records, _ = capture
    exc = ValueError("Failed with token abc123xyz")
    try:
        raise exc
    except Exception:
        logger.exception("boom")
    assert str(exc) == "Failed with token abc123xyz"


def test_nested_exception_chain(installed_shield, capture):
    logger, records, handler = capture
    try:
        try:
            raise ValueError("inner password=InnerSecret123")
        except ValueError as inner:
            raise RuntimeError("outer token abc123xyz789") from inner
    except Exception:
        logger.exception("chained")
    (record,) = records
    formatted = handler.formatter.format(record)  # type: ignore[union-attr]
    assert "InnerSecret123" not in formatted
    assert "abc123xyz789" not in formatted


def test_explicit_exc_info(installed_shield, capture):
    import sys

    logger, records, handler = capture
    try:
        raise ValueError("token abc123xyz")
    except Exception:
        logger.error("failed", exc_info=sys.exc_info())
    (record,) = records
    formatted = handler.formatter.format(record)  # type: ignore[union-attr]
    assert "abc123xyz" not in formatted


def test_no_exception_still_logs(installed_shield, capture):
    logger, records, _ = capture
    logger.error("plain error, no exc")
    assert records[0].getMessage() == "plain error, no exc"

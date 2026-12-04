import io
import logging

from logshield import LogShield


def _make_logger(name, streams):
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.handlers = []
    for s in streams:
        h = logging.StreamHandler(s)
        h.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        logger.addHandler(h)
    return logger


def test_two_handlers_both_protected(installed_shield):
    s1, s2 = io.StringIO(), io.StringIO()
    logger = _make_logger("logshield.test.two", [s1, s2])
    logger.info("Password: %s", "SuperSecret123")
    logger.info("API token: %s", "sk_live_123456789")
    logger.info("User email: john@example.com")
    for out in (s1.getvalue(), s2.getvalue()):
        assert "SuperSecret123" not in out
        assert "sk_live_123456789" not in out
        assert "john@example.com" not in out
        assert "[REDACTED_PASSWORD]" in out
        assert "j***@example.com" in out


def test_levels_and_lazy_args(installed_shield, capture):
    logger, records, _ = capture
    for level in (logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL):
        logger.log(level, "password=%s", "LevelSecret123")
    assert len(records) == 5
    for r in records:
        assert "LevelSecret123" not in r.getMessage()
        assert "[REDACTED_PASSWORD]" in r.getMessage()


def test_record_fields_sanitised(installed_shield, capture):
    logger, records, _ = capture
    logger.info("Password: %s", "SuperSecret123")
    (record,) = records
    assert "SuperSecret123" not in str(record.args)
    assert "SuperSecret123" not in str(record.msg)


def test_structured_arg_and_extra(installed_shield, capture):
    logger, records, _ = capture
    payload = {"username": "john", "password": "SuperSecret123"}
    logger.info("data %s", payload, extra={"api_key": "extra-key-123", "user": "bob"})
    (record,) = records
    assert "SuperSecret123" not in record.getMessage()
    assert payload["password"] == "SuperSecret123"  # original untouched
    assert record.__dict__["api_key"] == "[REDACTED_API_KEY]"
    assert record.__dict__["user"] == "bob"


def test_repeated_install_and_uninstall(capture):
    logger, records, _ = capture
    shield = LogShield()
    shield.install()
    shield.install()
    try:
        logger.info("password=%s", "RepeatSecret1")
    finally:
        shield.uninstall()
        shield.uninstall()
    assert "RepeatSecret1" not in records[0].getMessage()
    # Factory restored: new records are no longer redacted.
    logger.info("password=%s", "AfterUninstall1")
    assert "AfterUninstall1" in records[1].getMessage()


def test_custom_record_factory_preserved(capture):
    logger, records, _ = capture
    old_factory = logging.getLogRecordFactory()

    def custom_factory(*args, **kwargs):
        record = old_factory(*args, **kwargs)
        record.custom_marker = "present"
        return record

    logging.setLogRecordFactory(custom_factory)
    shield = LogShield()
    shield.install()
    try:
        logger.info("password=%s", "FactorySecret1")
        (record,) = records
        assert record.custom_marker == "present"  # type: ignore[attr-defined]
        assert "FactorySecret1" not in record.getMessage()
    finally:
        shield.uninstall()
        # Previous (custom) factory restored, not the stock one.
        assert logging.getLogRecordFactory() is custom_factory
        logging.setLogRecordFactory(old_factory)


def test_multiple_shields_and_child_logger(installed_shield):
    s1 = io.StringIO()
    logger = _make_logger("logshield.test.parent", [s1])
    child = logger.getChild("child")
    child.info("password=%s", "ChildSecret123")
    assert "ChildSecret123" not in s1.getvalue()


def test_context_manager(capture):
    logger, records, _ = capture
    with LogShield():
        logger.info("password=%s", "CtxSecret123")
    assert "CtxSecret123" not in records[0].getMessage()


def test_root_logger(installed_shield):
    stream = io.StringIO()
    root = logging.getLogger()
    handler = logging.StreamHandler(stream)
    old = root.handlers[:]
    root.handlers = [handler]
    try:
        logging.info("password=%s", "RootSecret123")
    finally:
        root.handlers = old
    assert "RootSecret123" not in stream.getvalue()


def test_mapping_args(installed_shield, capture):
    logger, records, _ = capture
    logger.info("password=%(password)s", {"password": "dictsecret1"})
    assert "dictsecret1" not in records[0].getMessage()
    assert "[REDACTED_PASSWORD]" in records[0].getMessage()

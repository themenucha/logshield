import logging

import pytest

from logshield import LogShield
from logshield.exceptions import InvalidConfigurationError


def test_secret_not_in_record_fields(installed_shield, capture):
    logger, records, _ = capture
    logger.info("auth %s", {"password": "SuperSecret123"}, extra={"token_value": "tok-secret-123"})
    (record,) = records
    blob = str(vars(record))
    assert "SuperSecret123" not in blob


def test_errors_do_not_leak_values():
    # Unknown-option error names the option, never its value.
    with pytest.raises(InvalidConfigurationError) as excinfo:
        LogShield(unknown_option="SuperSecret123")  # type: ignore[call-arg]
    assert "SuperSecret123" not in str(excinfo.value)
    assert "unknown_option" in str(excinfo.value)


def test_malformed_data_does_not_crash(installed_shield, capture):
    logger, records, _ = capture
    logger.info("weird %s", object())
    logger.info("%s", {"a": [1, {"password": "NestedSecret1"}]})
    assert "NestedSecret1" not in records[-1].getMessage()


def test_large_message(shield):
    text = ("hello world " * 5000) + " password=LargeSecret123"
    out = shield.redact(text)
    assert "LargeSecret123" not in out
    assert out.startswith("hello world")


def test_no_double_redaction_of_placeholders(shield):
    assert shield.redact("password=[REDACTED_PASSWORD]") == "password=[REDACTED_PASSWORD]"


def test_concurrent_logging(installed_shield):
    import io
    import threading

    stream = io.StringIO()
    logger = logging.getLogger("logshield.test.concurrent")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    handler = logging.StreamHandler(stream)
    logger.handlers = [handler]

    def worker(n: int) -> None:
        for i in range(50):
            logger.info("password=%s", f"ConcurrentSecret{n}-{i}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert "ConcurrentSecret" not in stream.getvalue()
    logger.handlers = []

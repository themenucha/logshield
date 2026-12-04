import logging

import pytest

from logshield import LogShield


@pytest.fixture()
def shield():
    s = LogShield()
    yield s
    s.uninstall()


@pytest.fixture()
def installed_shield():
    s = LogShield()
    s.install()
    yield s
    s.uninstall()


@pytest.fixture()
def capture():
    """A logger + list-handler pair isolated from other tests."""
    records: list[logging.LogRecord] = []

    class ListHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    logger = logging.getLogger("logshield.test.capture")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    handler = ListHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
    old_handlers = logger.handlers[:]
    logger.handlers = [handler]
    yield logger, records, handler
    logger.handlers = old_handlers

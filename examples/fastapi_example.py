"""FastAPI-style usage without a framework dependency.

LogShield is logging-only: install it at application startup and every
framework log record is protected. This example uses plain logging so
it runs without FastAPI installed; in a real app call ``install()``
in your app factory / startup hook.
"""

import logging

from logshield import LogShield


def create_app_shield() -> LogShield:
    shield = LogShield(redact_phone_numbers=False)
    shield.install()
    return shield


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    create_app_shield()
    logger = logging.getLogger("api")
    # Simulates a request handler logging headers and payload fields.
    logger.info("Authorization: Bearer abc123456789")
    logger.info("login email=%s password=%s", "john@example.com", "SuperSecret123")


if __name__ == "__main__":
    main()

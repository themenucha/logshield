"""Structured (dict) logging with nested data and exceptions."""

import logging

from logshield import LogShield


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    LogShield().install()
    logger = logging.getLogger("structured")
    logger.info(
        "User data: %s",
        {
            "username": "john",
            "email": "john@example.com",
            "password": "SuperSecret123",
            "profile": {"api_token": "secret-token-value"},
        },
    )
    try:
        raise ValueError("Failed authentication with token abc123xyz")
    except Exception:
        logger.exception("Request failed")


if __name__ == "__main__":
    main()

"""Basic LogShield usage: install once, log normally."""

import logging

from logshield import LogShield


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    shield = LogShield(redact_emails=True, redact_tokens=True, redact_passwords=True)
    shield.install()
    logger = logging.getLogger("myapp")
    logger.info("User email: john@example.com")
    logger.info("API token: %s", "sk_live_123456789")
    logger.info("Password: %s", "SuperSecret123")
    logger.info("Ordinary message with no secrets")
    shield.uninstall()


if __name__ == "__main__":
    main()

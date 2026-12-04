"""A :class:`logging.Filter` variant for handler/logger attachment.

Note: a filter on one handler does *not* protect other handlers.
Prefer :meth:`LogShield.install` (record factory) for global
protection; this filter is provided for targeted use.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from .core import LogShield


class LogShieldFilter(logging.Filter):
    """Sanitise records passing through the attached handler/logger."""

    def __init__(self, shield: LogShield) -> None:
        super().__init__()
        self.shield = shield

    def filter(self, record: logging.LogRecord) -> bool:
        from .logging_integration import sanitize_record

        sanitize_record(record, self.shield)
        return True

# Usage

## Protect all logging

```python
import logging
from logshield import LogShield

shield = LogShield()
shield.install()          # idempotent; preserves existing record factory
logging.basicConfig(level=logging.INFO)
logging.info("password=%s", "SuperSecret123")  # password=[REDACTED_PASSWORD]
shield.uninstall()        # restores the previous factory when last shield
```

Installation sanitises the `LogRecord` at creation via `logging.setLogRecordFactory`, so every handler (console, file, syslog wrappers, future handlers) receives clean data — unlike a handler filter, which protects only that handler. Multiple `LogShield` instances compose; uninstalling one leaves the others active.

As a context manager: `with LogShield(): ...`.

For a single handler only, `LogShieldFilter(shield)` is available, with the caveat above.

## Direct redaction

```python
shield.redact("Authorization: Bearer abc123")     # 'Authorization: [REDACTED_TOKEN]'
shield.redact_text("john@example.com")            # 'j***@example.com'
shield.redact_dict({"api_key": "k", "n": 1})      # {'api_key': '[REDACTED_API_KEY]', 'n': 1}
result = shield.redact_with_result("password=x")  # RedactionResult(value, count, categories)
```

Inputs are never mutated; containers are copied.

## Exceptions

```python
try:
    raise ValueError("auth failed token abc123xyz")
except Exception:
    logger.exception("request failed")   # traceback shows [REDACTED_TOKEN]
```

The original exception object keeps its original message; only the log record carries a sanitised copy and a pre-redacted `exc_text`.

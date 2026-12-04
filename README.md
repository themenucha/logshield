# LogShield

**Protect your Python application logs from accidentally exposing sensitive information.**

LogShield automatically detects and redacts passwords, API keys, tokens, emails, credit cards and other sensitive data from Python logs — before they reach any file, console or external logging system.

```python
import logging
from logshield import LogShield

LogShield().install()
logger = logging.getLogger("myapp")

logger.info("User email: john@example.com")   # User email: j***@example.com
logger.info("API token: %s", "sk_live_123456789")  # API token: [REDACTED_API_KEY]
logger.info("Password: %s", "SuperSecret123")      # Password: [REDACTED_PASSWORD]
```

No third-party runtime dependencies. Python 3.10+. MIT licensed.

> **Best-effort, not a guarantee.** LogShield reduces accidental exposure; it cannot detect every secret format. Keep secrets out of log statements where possible and treat logs as sensitive. See [docs/security.md](docs/security.md).

## Installation

```bash
pip install git+https://github.com/themenucha/logshield.git
```

A PyPI release under the name `logshield-py` is planned but deferred; until then, install from GitHub as above (or `pip install .` from a source checkout).

> **Name note:** an unrelated `logshield` package exists on PyPI (a cloud-API CLI). This library publishes as **`logshield-py`** and has no affiliation with it — it runs fully locally with zero runtime dependencies.

From source: `pip install .` in this repository.

## Quick start

Three lines protect every logger and handler in your process:

```python
import logging
from logshield import LogShield

shield = LogShield(redact_emails=True, redact_tokens=True, redact_passwords=True)
shield.install()
```

Redaction happens at `LogRecord` creation (via a record factory that preserves any existing custom factory), so **all** handlers — present and future — receive sanitised records. `shield.uninstall()` cleanly restores the previous factory. You can also use it as a context manager: `with LogShield(): ...`.

Direct use without logging:

```python
shield.redact("password=SuperSecret123")        # 'password=[REDACTED_PASSWORD]'
shield.redact({"email": "john@example.com"})    # {'email': 'j***@example.com'}
shield.redact_text("card 4111 1111 1111 1111")  # 'card [REDACTED_CREDIT_CARD]'
```

## What it detects

| Category | Examples | Default |
|---|---|---|
| Passwords | `password`, `passwd`, `pwd`, `customer_password` | on |
| API keys | `api_key`, `sk_live_…`, `AKIA…`, `ghp_…` | on |
| Tokens | `access_token`, Bearer, JWTs, `Authorization` | on |
| Secrets / private keys | `client_secret`, `-----BEGIN PRIVATE KEY-----` | on |
| Emails | partially masked `j***@example.com` | on |
| Credit cards | Luhn-validated numbers only | on |
| Phone numbers | `+1 555-123-4567` (noisy — opt-in) | off |
| HTTP headers | `Authorization`, `Cookie`, `X-API-Key`, … | on |
| Custom rules | your own `RegexRule` patterns | — |

Credit cards are Luhn-validated to cut false positives; bare words like "token expired" are left alone.

## Structured logging

Dictionaries, lists, tuples and nested data are redacted recursively (copies — your objects are never mutated), with circular-reference and max-depth protection:

```python
logger.info("User %s", {"password": "x", "profile": {"api_token": "y"}})
# User {'password': '[REDACTED_PASSWORD]', 'profile': {'api_token': '[REDACTED_TOKEN]'}}
```

Exceptions and tracebacks are sanitised too (the original exception object is not mutated), including nested `raise ... from ...` chains.

## Custom rules

```python
from logshield import LogShield, RegexRule

shield = LogShield(custom_rules=[
    RegexRule(name="customer_id", pattern=r"CUST-[0-9]{8}",
              replacement="[REDACTED_CUSTOMER_ID]"),
    RegexRule(name="employee", pattern=r"EMP-\d+", replacement="[REDACTED]"),
], sensitive_fields=["database_credentials"])
```

Rule names must be unique, regexes are validated at startup, and nested-quantifier patterns such as `(a+)+` are rejected to limit ReDoS risk.

## Configuration

All options are validated eagerly; invalid options raise `ValueError` naming the option (never a secret value). A `LogShieldConfig` can be shared across instances and exported with `config.to_dict()`. Highlights: per-category switches, `replacement="[REDACTED]"` global override, `replacements={...}` per category, `mask_emails`, `max_depth`, `excluded_fields`, `strict_mode`. Full reference: [docs/configuration.md](docs/configuration.md).

## Performance

Patterns are compiled once and disabled categories cost almost nothing; a disabled shield is a no-op. Redaction is pure string/container work — no threads, no I/O, no network. See [docs/performance.md](docs/performance.md) and `benchmarks/bench_logging.py`. Overhead is small but not zero.

## Documentation

- [Installation](docs/installation.md) · [Usage](docs/usage.md) · [Configuration](docs/configuration.md)
- [Custom rules](docs/custom_rules.md) · [Security & limitations](docs/security.md) · [Performance](docs/performance.md)
- Examples: [basic](examples/basic_usage.py) · [custom rules](examples/custom_rules.py) · [structured](examples/structured_logging.py) · [FastAPI-style](examples/fastapi_example.py)

## Compatibility & limitations

- Protects records created through the standard `logging` factory path. `print`, direct `handler.emit(record)` with hand-built records, and formatters that re-format `record.exc_info` themselves bypass parts of the protection — see [docs/security.md](docs/security.md).
- `extra=` attributes are sanitised before formatters read them (formatters call `getMessage()` first); code reading raw extras before formatting may still see originals.

## Roadmap

Structured `extra`/JSON formatter helpers, more token formats, async-handler audit, framework recipes (Django/FastAPI guides) as documentation-only integrations.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE). Changelog: [CHANGELOG.md](CHANGELOG.md).

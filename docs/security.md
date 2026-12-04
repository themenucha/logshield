# Security model & limitations

## What LogShield does

- Sanitises `LogRecord.msg`, `args`, `exc_info`/`exc_text`, `stack_info` and `extra` attributes before formatters/handlers emit them, for all handlers via a record factory.
- Copies structured data instead of mutating application objects; never calls arbitrary object methods (`__repr__`/`__str__` of unknown objects) to hunt for secrets.
- Never includes log values in its own error messages, performs no network I/O, telemetry, threads or disk writes.

## What it does not guarantee

**Detection is best-effort, not complete.** Novel token formats, secrets split across messages, encoded/obfuscated secrets (base64 of a password), secrets in binary payloads, and values that only become sensitive in context will be missed. Do not rely on LogShield as your only control:

- Avoid logging secrets in the first place; log identifiers, not credentials.
- Treat log storage as sensitive; restrict access and set retention limits.
- Rotate any credential that may have been logged before LogShield was installed.

## Known bypasses / unsupported paths

- `print()`, direct file writes, and third-party SDKs that bypass `logging`.
- Hand-built `LogRecord` objects passed straight to `handler.emit()` / `handler.handle()`.
- Formatters that format `record.exc_info` themselves instead of using the sanitised `exc_text`/exception copy, or that read raw `extra` attributes before `getMessage()` is called.
- Handlers that pickle records (e.g. `QueueHandler`) — the receiving side should also install LogShield.
- A custom record factory installed *after* LogShield that wraps and re-introduces original values; install order matters and is documented in `docs/usage.md`.
- Phone-number detection is off by default because ordinary numbers collide with phone formats.

## ReDoS posture

Built-in patterns are fixed and compiled once. Custom patterns are length-capped and screened for nested quantifiers, but a determined user can still write a slow regex — only accept rules from trusted code, never from user input or config files writable by untrusted parties.

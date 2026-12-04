# Configuration

Pass options to `LogShield(...)` or share a `LogShieldConfig` via `LogShield(config=cfg)`. Invalid options raise `ValueError`/`InvalidConfigurationError` at construction — never silently ignored, and messages contain option names only.

| Option | Default | Meaning |
|---|---|---|
| `enabled` | `True` | Master switch; disabled = pass-through |
| `redact_passwords` | `True` | password/passwd/pwd/passphrase fields |
| `redact_api_keys` | `True` | api_key fields and known key formats |
| `redact_tokens` | `True` | token fields, Bearer, JWTs |
| `redact_secrets` | `True` | secret/client_secret/credentials fields |
| `redact_private_keys` | `True` | PEM private-key blocks |
| `redact_emails` | `True` | email addresses |
| `redact_credit_cards` | `True` | Luhn-valid card numbers |
| `redact_phone_numbers` | `False` | phone numbers (false-positive prone) |
| `replacement` | `None` | Global replacement overriding all categories |
| `replacements` | `{}` | `{RedactionCategory.EMAIL: "..."}` overrides |
| `sensitive_fields` | `[]` | Extra secret field names (affix-matched) |
| `excluded_fields` | `[]` | Field names never treated as secrets |
| `custom_rules` | `[]` | `RegexRule` list; names must be unique |
| `max_depth` | `10` | Structured recursion limit (1–100) |
| `mask_emails` | `True` | `j***@example.com` instead of `[REDACTED_EMAIL]` |
| `field_match_mode` | `NORMALIZED` | `EXACT` / `CASE_INSENSITIVE` / `NORMALIZED` |
| `allow_affix_matching` | `True` | `customer_password` matches `password` |
| `strict_mode` | `False` | Reserved stricter heuristics toggle |

Default replacements: `[REDACTED_PASSWORD]`, `[REDACTED_API_KEY]`, `[REDACTED_TOKEN]`, `[REDACTED_EMAIL]`, `[REDACTED_CREDIT_CARD]`, `[REDACTED_PHONE]`, `[REDACTED_PRIVATE_KEY]`, `[REDACTED_SECRET]`. Passwords, keys and tokens are never partially revealed; only emails support partial masking.

Export with `shield.config.to_dict()` (contains no log data). Field matching is case-insensitive and treats `api_key`/`apiKey`/`API-KEY` as the same name in `NORMALIZED` mode.

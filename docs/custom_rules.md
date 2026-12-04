# Custom rules

```python
from logshield import LogShield, RegexRule

shield = LogShield(custom_rules=[
    RegexRule(name="customer_id", pattern=r"CUST-[0-9]{8}",
              replacement="[REDACTED_CUSTOMER_ID]"),
    RegexRule(name="internal_ref", pattern=r"REF-([A-Z]+-\d+)",
              replacement="[REDACTED_REF]", enabled=True),
])
```

Rules:

- `name` must be unique across the config (letters, digits, `_-.`).
- If the pattern has a capture group, only group 1 is replaced; otherwise the whole match is replaced.
- `enabled=False` validates but never applies the rule.
- Patterns are compiled once at construction. Invalid regexes and nested-quantifier patterns (e.g. `(a+)+`, a ReDoS risk) raise `InvalidRuleError` immediately; patterns are capped at 1000 characters.
- Rules never execute code — they are plain `re` substitutions.
- Custom rules run before built-in text patterns, so they can claim formats the built-ins would otherwise partially match.

Also see `sensitive_fields=[...]` for name-based redaction without regexes.

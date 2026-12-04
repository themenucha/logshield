"""Custom regex rules and sensitive field names."""

from logshield import LogShield, RegexRule

shield = LogShield(
    sensitive_fields=["database_credentials"],
    custom_rules=[
        RegexRule(
            name="customer_id", pattern=r"CUST-[0-9]{8}", replacement="[REDACTED_CUSTOMER_ID]"
        )
    ],
)

print(shield.redact("order for CUST-12345678 shipped"))
print(shield.redact_dict({"database_credentials": "db-pass-123", "order": 42}))

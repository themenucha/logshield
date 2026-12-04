"""Built-in sensitive-field names, patterns and validators."""

from __future__ import annotations

import re

from .types import RedactionCategory

# ---------------------------------------------------------------------------
# Sensitive field names (all stored lower-case)
# ---------------------------------------------------------------------------

PASSWORD_FIELDS: frozenset[str] = frozenset(
    {"password", "passwd", "pwd", "passphrase", "currentpassword", "newpassword"}
)

API_KEY_FIELDS: frozenset[str] = frozenset({"apikey", "api_key", "api-key", "x-api-key", "xapikey"})

TOKEN_FIELDS: frozenset[str] = frozenset(
    {
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "authtoken",
        "auth_token",
        "bearertoken",
        "bearer_token",
        "idtoken",
        "id_token",
        "sessiontoken",
        "session_token",
        "csrftoken",
        "csrf_token",
        "token",
    }
)

SECRET_FIELDS: frozenset[str] = frozenset(
    {
        "secret",
        "clientsecret",
        "client_secret",
        "secretkey",
        "secret_key",
        "privatekey",
        "private_key",
        "databasecredentials",
        "credentials",
        "credential",
    }
)

# Maps normalised field name -> category. Order matters for the generic
# ``category_for_field`` fallback (suffix matching).
FIELD_CATEGORY: dict[str, RedactionCategory] = {}
for _n in PASSWORD_FIELDS:
    FIELD_CATEGORY[_n] = RedactionCategory.PASSWORD
for _n in API_KEY_FIELDS:
    FIELD_CATEGORY[_n] = RedactionCategory.API_KEY
for _n in TOKEN_FIELDS:
    FIELD_CATEGORY[_n] = RedactionCategory.TOKEN
for _n in SECRET_FIELDS:
    FIELD_CATEGORY[_n] = RedactionCategory.SECRET
# Field-specific overrides (checked before the generic sets above by
# normalisation of the raw name).
FIELD_CATEGORY.update(
    {
        "authorization": RedactionCategory.TOKEN,
        "proxyauthorization": RedactionCategory.TOKEN,
        "proxy-authorization": RedactionCategory.TOKEN,
        "cookie": RedactionCategory.SECRET,
        "set-cookie": RedactionCategory.SECRET,
        "setcookie": RedactionCategory.SECRET,
        "x-auth-token": RedactionCategory.TOKEN,
        "xauthtoken": RedactionCategory.TOKEN,
        "apitoken": RedactionCategory.TOKEN,
        "api_token": RedactionCategory.TOKEN,
    }
)

SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    }
)

DEFAULT_SENSITIVE_FIELDS: frozenset[str] = frozenset(FIELD_CATEGORY) | SENSITIVE_HEADERS

DEFAULT_REPLACEMENTS: dict[RedactionCategory, str] = {
    RedactionCategory.PASSWORD: "[REDACTED_PASSWORD]",
    RedactionCategory.API_KEY: "[REDACTED_API_KEY]",
    RedactionCategory.TOKEN: "[REDACTED_TOKEN]",
    RedactionCategory.EMAIL: "[REDACTED_EMAIL]",
    RedactionCategory.CREDIT_CARD: "[REDACTED_CREDIT_CARD]",
    RedactionCategory.PHONE: "[REDACTED_PHONE]",
    RedactionCategory.PRIVATE_KEY: "[REDACTED_PRIVATE_KEY]",
    RedactionCategory.SECRET: "[REDACTED_SECRET]",
    RedactionCategory.CUSTOM: "[REDACTED]",
    RedactionCategory.GENERIC: "[REDACTED]",
}


def normalize_field(name: str) -> str:
    """Normalise a field name: lower-case, strip ``_``/``-``/spaces."""
    return re.sub(r"[_\-\s]", "", name.lower())


# Normalised-name -> category, built once at import time.
_NORMALIZED_CATEGORY: dict[str, RedactionCategory] = {}
for _raw, _cat in FIELD_CATEGORY.items():
    _NORMALIZED_CATEGORY.setdefault(normalize_field(_raw), _cat)
# More specific categories win for ambiguous normalised names.
_NORMALIZED_CATEGORY["apikey"] = RedactionCategory.API_KEY
_NORMALIZED_CATEGORY["privatekey"] = RedactionCategory.PRIVATE_KEY
_NORMALIZED_CATEGORY["secretkey"] = RedactionCategory.SECRET


def luhn_valid(candidate: str) -> bool:
    """Return True if ``candidate`` (digits, spaces, dashes) passes Luhn."""
    digits = [int(c) for c in candidate if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Compiled patterns (compiled once, reused everywhere)
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# Candidate card numbers; every candidate is Luhn-validated before use.
CREDIT_CARD_RE = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")

PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[ .\-]?)?(?:\(\d{3}\)[ .\-]?|\d{3}[ .\-])\d{3}[ .\-]\d{4}(?!\d)"
    r"|(?<!\d)\+\d{1,3}[ .\-]\d{3,4}[ .\-]\d{3,4}[ .\-]\d{3,4}(?!\d)"
)

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")

BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/=]{8,}")

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
    r"[\s\S]*?"
    r"-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
)

# Well-known token prefixes (conservative; not an exhaustive claim).
KNOWN_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-(?:live|test|proj)-[A-Za-z0-9_\-]{8,}"
    r"|sk_live_[A-Za-z0-9]{8,}|sk_test_[A-Za-z0-9]{8,}"
    r"|rk_live_[A-Za-z0-9]{8,}|pk_live_[A-Za-z0-9]{8,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_\-]{16,}"
    r"|xox[bpas]-[A-Za-z0-9\-]{10,}"
    r"|AIza[A-Za-z0-9_\-]{20,}"
    r")\b"
)

# ``field: value`` / ``field=value`` / ``field => value`` in free text.
# Group 1 = field name, group 2 = separator (incl. surrounding space),
# group 3 = optional opening quote, group 4 = value.
_FIELD_ALT = (
    r"password|passwd|pwd|passphrase|secret|client_secret|client-secret"
    r"|api_key|api-key|apikey|access_token|access-token|refresh_token"
    r"|auth_token|bearer_token|private_key|secret_key|authorization"
    r"|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|token"
)
FIELD_VALUE_RE = re.compile(
    r"(?i)\b(" + _FIELD_ALT + r")(\s*(?::|=>|=)\s*)([\"']?)([^\s\"',;}\]]+)\3?"
)
# Whitespace-separated assignment, e.g. ``token abc123xyz`` in exception
# messages. The value must look secret-like (digit/symbol or long) to
# limit false positives such as "token expired".
WHITESPACE_FIELD_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api_key|api-key|apikey|access_token"
    r"|access-token|auth_token|bearer_token|token)(\s+)"
    r"([A-Za-z0-9_\-.+/=]{6,})"
)

# Header style: ``Authorization: Bearer xxx`` handled by BEARER_RE too.
HEADER_VALUE_RE = re.compile(
    r"(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)"
    r"(\s*:\s*)(.+?)(?=(?:\s{2,}|\s*[,;]\s*(?:[A-Za-z-]+:)|$))"
)

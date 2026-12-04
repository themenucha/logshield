"""Central redaction engine."""

from __future__ import annotations

import re
from typing import Any

from .config import LogShieldConfig
from .detector import Detector
from .patterns import (
    BEARER_RE,
    CREDIT_CARD_RE,
    EMAIL_RE,
    FIELD_VALUE_RE,
    HEADER_VALUE_RE,
    JWT_RE,
    KNOWN_TOKEN_RE,
    PHONE_RE,
    PRIVATE_KEY_RE,
    WHITESPACE_FIELD_RE,
    luhn_valid,
    normalize_field,
)
from .rules import RegexRule
from .types import RedactionCategory, RedactionResult

_PLACEHOLDER_VALUES = frozenset({"none", "null", "true", "false"})
_MIN_FIELD_VALUE_LEN = 3


def mask_email(email: str) -> str:
    """Partially mask an email: ``john@example.com`` -> ``j***@example.com``."""
    local, sep, domain = email.partition("@")
    if not sep or not local:
        return "[REDACTED_EMAIL]"
    return f"{local[0]}***@{domain}"


class RedactionEngine:
    """Applies all configured detection/redaction rules. Thread-safe
    for concurrent use (all state is immutable after construction)."""

    def __init__(self, config: LogShieldConfig) -> None:
        self.config = config
        extra: dict[str, RedactionCategory] = {}
        for name in config.sensitive_fields:
            extra[normalize_field(name)] = RedactionCategory.SECRET
        # Infer a more precise category when the extra name wraps a known one.
        from .detector import _AFFIX_CANDIDATES, _AFFIX_SKIP
        from .patterns import _NORMALIZED_CATEGORY

        for key in list(extra):
            if key in _NORMALIZED_CATEGORY:
                extra[key] = _NORMALIZED_CATEGORY[key]
                continue
            for frag, cat in _AFFIX_CANDIDATES:
                if frag in _AFFIX_SKIP:
                    continue
                if key.endswith(frag) or key.startswith(frag):
                    extra[key] = cat
                    break
        excluded = frozenset(normalize_field(n) for n in config.excluded_fields)
        self.detector = Detector(
            extra_fields=extra,
            excluded_normalized=excluded,
            match_mode=config.field_match_mode,
            allow_affix_matching=config.allow_affix_matching,
        )
        self._rules = [r for r in config.custom_rules if r.enabled]

    # -- text ------------------------------------------------------------
    def redact_text_with_stats(self, text: str) -> tuple[str, int, set[RedactionCategory]]:
        cfg = self.config
        if not cfg.enabled or not text:
            return text, 0, set()
        count = 0
        cats: set[RedactionCategory] = set()
        out = text

        def _sub(pattern: re.Pattern[str], repl_fn, category: RedactionCategory, s: str) -> str:
            nonlocal count
            if not cfg.category_enabled(category):
                return s

            def _r(m: re.Match[str]) -> str:
                nonlocal count
                replacement = repl_fn(m)
                if replacement is None or replacement == m.group(0):
                    return m.group(0)
                count += 1
                cats.add(category)
                return str(replacement)

            return pattern.sub(_r, s)

        # 1. Private key blocks (may span lines).
        out = _sub(
            PRIVATE_KEY_RE,
            lambda m: cfg.replacement_for(RedactionCategory.PRIVATE_KEY),
            RedactionCategory.PRIVATE_KEY,
            out,
        )

        # 2. Custom rules.
        for rule in self._rules:
            if not cfg.category_enabled(rule.category):
                continue

            def _custom(m: re.Match[str], rule: RegexRule = rule) -> str:
                nonlocal count
                count += 1
                cats.add(rule.category)
                if m.lastindex and m.lastindex >= 1:
                    start, end = m.span(1)
                    whole = m.group(0)
                    offset = m.start()
                    return str(whole[: start - offset] + rule.replacement + whole[end - offset :])
                return str(rule.replacement)

            out = rule.compiled.sub(_custom, out)

        # 2b. HTTP headers first so ``Authorization: Bearer x`` is
        # consumed whole rather than as a ``field=Bearer`` assignment.
        def _header_repl(m: re.Match[str]) -> str:
            name = m.group(1)
            cat = self.detector.category_for_field(name) or RedactionCategory.SECRET
            return f"{name}{m.group(2)}{cfg.replacement_for(cat)}"

        if cfg.category_enabled(RedactionCategory.TOKEN) or cfg.category_enabled(
            RedactionCategory.SECRET
        ):

            def _header_counting(m: re.Match[str]) -> str:
                nonlocal count
                if m.group(3).strip().startswith("[REDACTED"):
                    return m.group(0)
                count += 1
                cats.add(RedactionCategory.TOKEN)
                return _header_repl(m)

            out = HEADER_VALUE_RE.sub(_header_counting, out)

        # 3. ``field=value`` assignments in free text.
        def _field_repl(m: re.Match[str]) -> str | None:
            field_name, sep, quote, value = m.group(1), m.group(2), m.group(3), m.group(4)
            if not value or len(value) < _MIN_FIELD_VALUE_LEN:
                return None
            if value.startswith("%") or value.startswith("{") or value.startswith("[REDACTED"):
                return None
            if value.lower() in _PLACEHOLDER_VALUES:
                return None
            cat = self.detector.category_for_field(field_name)
            if cat is None:
                # Custom sensitive field written verbatim in text.
                if normalize_field(field_name) in {
                    normalize_field(n) for n in cfg.sensitive_fields
                }:
                    cat = RedactionCategory.SECRET
                else:
                    return None
            if not cfg.category_enabled(cat):
                return None
            q = quote or ""
            return f"{field_name}{sep}{q}{cfg.replacement_for(cat)}{q}"

        if any(
            cfg.category_enabled(c)
            for c in (
                RedactionCategory.PASSWORD,
                RedactionCategory.API_KEY,
                RedactionCategory.TOKEN,
                RedactionCategory.SECRET,
                RedactionCategory.PRIVATE_KEY,
            )
        ):

            def _counting(m: re.Match[str]) -> str:
                nonlocal count
                r = _field_repl(m)
                if r is None or r == m.group(0):
                    return m.group(0)
                count += 1
                cat = self.detector.category_for_field(m.group(1))
                cats.add(cat if cat is not None else RedactionCategory.SECRET)
                return r

            out = FIELD_VALUE_RE.sub(_counting, out)

        # 3b. Whitespace-separated assignments (exception messages etc.).
        def _ws_repl(m: re.Match[str]) -> str | None:
            field_name, sep, value = m.group(1), m.group(2), m.group(3)
            if value.startswith("%") or value.startswith("[REDACTED"):
                return None
            if not any(c.isdigit() for c in value) and len(value) < 12:
                return None
            cat = self.detector.category_for_field(field_name)
            if cat is None or not cfg.category_enabled(cat):
                return None
            return f"{field_name}{sep}{cfg.replacement_for(cat)}"

        def _ws_counting(m: re.Match[str]) -> str:
            nonlocal count
            r = _ws_repl(m)
            if r is None or r == m.group(0):
                return m.group(0)
            count += 1
            cat = self.detector.category_for_field(m.group(1))
            if cat is not None:
                cats.add(cat)
            return r

        out = WHITESPACE_FIELD_RE.sub(_ws_counting, out)

        # 5. Bearer tokens.
        out = _sub(
            BEARER_RE,
            lambda m: "Bearer " + cfg.replacement_for(RedactionCategory.TOKEN),
            RedactionCategory.TOKEN,
            out,
        )
        # 6. JWTs.
        out = _sub(
            JWT_RE,
            lambda m: cfg.replacement_for(RedactionCategory.TOKEN),
            RedactionCategory.TOKEN,
            out,
        )
        # 7. Known token formats.
        out = _sub(
            KNOWN_TOKEN_RE,
            lambda m: cfg.replacement_for(RedactionCategory.API_KEY),
            RedactionCategory.API_KEY,
            out,
        )
        # 8. Emails.
        if (
            cfg.mask_emails
            and cfg.replacement is None
            and RedactionCategory.EMAIL not in cfg.replacements
        ):
            out = _sub(EMAIL_RE, lambda m: mask_email(m.group(0)), RedactionCategory.EMAIL, out)
        else:
            out = _sub(
                EMAIL_RE,
                lambda m: cfg.replacement_for(RedactionCategory.EMAIL),
                RedactionCategory.EMAIL,
                out,
            )

        # 9. Credit cards (Luhn-validated).
        def _card_repl(m: re.Match[str]) -> str | None:
            return (
                cfg.replacement_for(RedactionCategory.CREDIT_CARD)
                if luhn_valid(m.group(0))
                else None
            )

        out = _sub(CREDIT_CARD_RE, _card_repl, RedactionCategory.CREDIT_CARD, out)
        # 10. Phone numbers (opt-in).
        out = _sub(
            PHONE_RE,
            lambda m: cfg.replacement_for(RedactionCategory.PHONE),
            RedactionCategory.PHONE,
            out,
        )
        return out, count, cats

    def redact_text(self, text: str) -> str:
        return self.redact_text_with_stats(text)[0]

    # -- structured --------------------------------------------------------
    def redact_value_with_stats(self, value: Any) -> tuple[Any, int, set[RedactionCategory]]:
        from .structured import redact_structure

        if not self.config.enabled:
            return value, 0, set()
        result, count, cats = redact_structure(self, value)
        return result, count, cats

    def redact_value(self, value: Any) -> Any:
        return self.redact_value_with_stats(value)[0]

    def redact_with_result(self, value: Any) -> RedactionResult:
        redacted, count, cats = self.redact_value_with_stats(value)
        return RedactionResult(
            value=redacted, count=count, categories=tuple(sorted(cats, key=lambda c: c.value))
        )

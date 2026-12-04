"""Recursive redaction of structured (dict/list/tuple) data."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from .redactor import RedactionEngine
    from .types import RedactionCategory

CIRCULAR_PLACEHOLDER = "[CIRCULAR_REFERENCE]"
MAX_DEPTH_PLACEHOLDER = "[MAX_DEPTH_EXCEEDED]"


def redact_structure(
    engine: RedactionEngine,
    value: Any,
    *,
    depth: int = 0,
    seen: set[int] | None = None,
) -> tuple[Any, int, set]:
    """Return ``(redacted_copy, count, categories)`` for ``value``.

    Never mutates ``value``; containers are copied. Unknown objects are
    returned unchanged (their methods are never called for inspection).
    """
    config = engine.config
    if depth > config.max_depth:
        return MAX_DEPTH_PLACEHOLDER, 0, set()
    if seen is None:
        seen = set()

    if isinstance(value, dict):
        oid = id(value)
        if oid in seen:
            return CIRCULAR_PLACEHOLDER, 0, set()
        seen.add(oid)
        try:
            out: dict[Any, Any] = {}
            count = 0
            cats: set[RedactionCategory] = set()
            for k, v in value.items():
                cat = engine.detector.category_for_field(k) if isinstance(k, str) else None
                if cat is not None and config.category_enabled(cat):
                    if v is None or (isinstance(v, str) and v == ""):
                        out[k] = v
                    else:
                        out[k] = config.replacement_for(cat)
                        count += 1
                        cats.add(cat)
                    continue
                new_v, c, cc = redact_structure(engine, v, depth=depth + 1, seen=seen)
                out[k] = new_v
                count += c
                cats |= cc
            return out, count, cats
        finally:
            seen.discard(oid)

    if isinstance(value, (list, tuple)):
        oid = id(value)
        if oid in seen:
            return CIRCULAR_PLACEHOLDER, 0, set()
        seen.add(oid)
        try:
            items = []
            count = 0
            cats2: set[RedactionCategory] = set()
            for item in value:
                new_item, c, cc = redact_structure(engine, item, depth=depth + 1, seen=seen)
                items.append(new_item)
                count += c
                cats2 |= cc
            result: Any = tuple(items) if isinstance(value, tuple) else items
            return result, count, cats2
        finally:
            seen.discard(oid)

    if isinstance(value, (set, frozenset)):
        oid = id(value)
        if oid in seen:
            return CIRCULAR_PLACEHOLDER, 0, set()
        seen.add(oid)
        try:
            items = []
            count = 0
            cats3: set[RedactionCategory] = set()
            for item in value:
                new_item, c, cc = redact_structure(engine, item, depth=depth + 1, seen=seen)
                items.append(new_item)
                count += c
                cats3 |= cc
            result = type(value)(items)
            return result, count, cats3
        finally:
            seen.discard(oid)

    if isinstance(value, str):
        new_text, c, cc = engine.redact_text_with_stats(value)
        return new_text, c, cc

    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return value, 0, set()
        new_text, c, cc = engine.redact_text_with_stats(text)
        encoded = new_text.encode("utf-8")
        return (bytearray(encoded) if isinstance(value, bytearray) else encoded), c, cc

    # Numbers, bools, None and arbitrary objects pass through untouched.
    return value, 0, set()

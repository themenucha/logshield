"""Field-name based detection of sensitive data."""

from __future__ import annotations

from .patterns import _NORMALIZED_CATEGORY, normalize_field
from .types import FieldMatchMode, RedactionCategory

# Normalised fragments used for affix matching, longest first so that
# e.g. ``customer_apikey`` maps to API_KEY rather than a shorter match.
_AFFIX_CANDIDATES: list[tuple[str, RedactionCategory]] = sorted(
    _NORMALIZED_CATEGORY.items(), key=lambda kv: -len(kv[0])
)
# ``token`` alone is too generic for affix matching (``csrf_token`` is
# listed exactly, but ``token_count`` must not be treated as a secret).
_AFFIX_SKIP: frozenset[str] = frozenset({"token", "secret", "cookie", "credentials", "credential"})


class Detector:
    """Decides whether a field name denotes sensitive data."""

    def __init__(
        self,
        *,
        extra_fields: dict[str, RedactionCategory] | None = None,
        excluded_normalized: frozenset[str] = frozenset(),
        match_mode: FieldMatchMode = FieldMatchMode.NORMALIZED,
        allow_affix_matching: bool = True,
    ) -> None:
        self._extra = extra_fields or {}
        self._excluded = excluded_normalized
        self._mode = match_mode
        self._allow_affix = allow_affix_matching
        self._cache: dict[str, RedactionCategory | None] = {}

    def category_for_field(self, name: object) -> RedactionCategory | None:
        """Return the category for field ``name`` or None if not sensitive."""
        if not isinstance(name, str) or not name:
            return None
        cached = self._cache.get(name)
        if cached is not None or name in self._cache:
            return cached
        result = self._lookup(name)
        if len(self._cache) < 4096:
            self._cache[name] = result
        return result

    def _lookup(self, name: str) -> RedactionCategory | None:
        if self._mode is FieldMatchMode.EXACT:
            from .patterns import FIELD_CATEGORY

            return FIELD_CATEGORY.get(name) or self._extra.get(name)
        if normalize_field(name) in self._excluded:
            return None
        if self._mode is FieldMatchMode.CASE_INSENSITIVE:
            from .patterns import FIELD_CATEGORY

            lowered = name.lower()
            for raw, cat in FIELD_CATEGORY.items():
                if raw.lower() == lowered:
                    return cat
            for raw, cat in self._extra.items():
                if raw.lower() == lowered:
                    return cat
            return None
        # NORMALIZED
        norm = normalize_field(name)
        if norm in self._extra:
            return self._extra[norm]
        if norm in _NORMALIZED_CATEGORY:
            return _NORMALIZED_CATEGORY[norm]
        if self._allow_affix:
            for frag, cat in _AFFIX_CANDIDATES:
                if frag in _AFFIX_SKIP:
                    continue
                if norm.endswith(frag) or norm.startswith(frag):
                    return cat
            for frag, cat in sorted(self._extra.items(), key=lambda kv: -len(kv[0])):
                if (
                    frag
                    and frag not in _AFFIX_SKIP
                    and (norm.endswith(frag) or norm.startswith(frag))
                ):
                    return cat
        return None

    def is_sensitive_field(self, name: object) -> bool:
        return self.category_for_field(name) is not None

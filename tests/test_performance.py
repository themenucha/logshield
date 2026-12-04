import time

from logshield import LogShield


def _timeit(fn, n=2000):
    start = time.perf_counter()
    for _ in range(n):
        fn()
    return time.perf_counter() - start


def test_redact_clean_text_is_fast(shield):
    # Generous bound: 2000 clean messages must take well under 5s.
    elapsed = _timeit(lambda: shield.redact("just an ordinary log message"))
    assert elapsed < 5.0


def test_redact_sensitive_text_is_fast(shield):
    elapsed = _timeit(lambda: shield.redact("password=abc12345 user john@example.com"))
    assert elapsed < 5.0


def test_large_nested_dict(shield):
    data = {f"key{i}": {"nested": [f"value{i}", {"password": "perfsecret"}]} for i in range(200)}
    out = shield.redact(data)
    assert "perfsecret" not in str(out)


def test_disabled_shield_near_zero_work():
    s = LogShield(enabled=False)
    text = "password=abc12345"
    assert _timeit(lambda: s.redact(text), n=5000) < 5.0

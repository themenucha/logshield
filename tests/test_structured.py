from logshield import LogShield


def test_nested_dict_example(shield):
    data = {
        "username": "john",
        "email": "john@example.com",
        "password": "SuperSecret123",
        "profile": {"api_token": "secret-token-value"},
    }
    out = shield.redact(data)
    assert out == {
        "username": "john",
        "email": "j***@example.com",
        "password": "[REDACTED_PASSWORD]",
        "profile": {"api_token": "[REDACTED_TOKEN]"},
    }
    # Original not mutated.
    assert data["password"] == "SuperSecret123"
    assert data["profile"]["api_token"] == "secret-token-value"


def test_lists_and_tuples(shield):
    out = shield.redact({"items": ["john@example.com", ("password=abc12345",)]})
    assert out == {"items": ["j***@example.com", ("password=[REDACTED_PASSWORD]",)]}
    assert isinstance(out["items"][1], tuple)


def test_circular_reference(shield):
    data: dict = {"name": "x"}
    data["self"] = data
    out = shield.redact(data)
    assert out["name"] == "x"
    assert out["self"] == "[CIRCULAR_REFERENCE]"


def test_max_depth():
    s = LogShield(max_depth=3)
    deep = cur = {}
    for _ in range(8):
        cur["n"] = {}
        cur = cur["n"]
    cur["password"] = "deepsecret123"
    out = s.redact(deep)
    assert "deepsecret123" not in str(out)


def test_unusual_objects_untouched(shield):
    class Weird:
        def __repr__(self):
            raise AssertionError("must not be called")

    w = Weird()
    out = shield.redact({"obj": w, "n": 42, "ok": True, "none": None})
    assert out["obj"] is w
    assert out["n"] == 42 and out["ok"] is True and out["none"] is None


def test_empty_password_value_kept(shield):
    assert shield.redact_dict({"password": ""}) == {"password": ""}
    assert shield.redact_dict({"password": None}) == {"password": None}


def test_bytes_value(shield):
    assert shield.redact(b"password=abc12345") == b"password=[REDACTED_PASSWORD]"


def test_redact_dict_type_check(shield):
    try:
        shield.redact_dict(["not-a-dict"])  # type: ignore[arg-type]
        raise AssertionError("expected TypeError")
    except TypeError:
        pass

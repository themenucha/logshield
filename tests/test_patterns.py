from logshield.patterns import luhn_valid


def test_luhn_valid_numbers():
    assert luhn_valid("4111 1111 1111 1111")
    assert luhn_valid("4111111111111111")
    assert luhn_valid("378282246310005")  # Amex test number


def test_luhn_invalid_numbers():
    assert not luhn_valid("1234 5678 9012 3456")
    assert not luhn_valid("4111 1111 1111 1112")
    assert not luhn_valid("123")

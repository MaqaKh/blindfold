from blindfold.detectors import find_api_keys, find_cards, find_emails, find_otps, luhn_ok, scan


def texts(line, hits):
    return [line[h.start:h.end] for h in hits]


def test_luhn():
    assert luhn_ok("4242424242424242")
    assert luhn_ok("5555555555554444")
    assert not luhn_ok("4242424242424241")


def test_cards_found_in_common_layouts():
    for line, want in [
        ("Card number 4242 4242 4242 4242", "4242 4242 4242 4242"),
        ("card:4242-4242-4242-4242 exp 12/29", "4242-4242-4242-4242"),
        ("Amex 378282246310005", "378282246310005"),
    ]:
        assert texts(line, find_cards(line)) == [want]


def test_cards_ignore_numbers_that_fail_luhn_or_are_too_short():
    for line in [
        "Order 4242 4242 4242 4241",       # fails Luhn
        "Phone +1 212 555 0147",              # too short
        "0000 0000 0000 0000",               # one repeated digit
        "Invoice total 1250.00 on 2026-12-18",
    ]:
        assert list(find_cards(line)) == []


def test_otp_needs_a_nearby_code_word():
    assert texts("Your verification code is 482913", find_otps("Your verification code is 482913")) == ["482913"]
    assert texts("482 913", find_otps("482 913", context="Your login code")) == ["482 913"]
    assert list(find_otps("Total due 482913 USD")) == []
    assert list(find_otps("Meeting at 2026")) == []
    # a code on the line above doesn't make the next line's numbers codes
    assert list(find_otps("Total due 1250 USD on 2026-12-18", context="Your verification code is 482913")) == []
    assert list(find_otps("Enter the code sent on 2026-12-18")) == []


def test_api_keys():
    line = "OPENAI_API_KEY=sk-proj-Q7f3Kd92LmZx81PqRt5Vw0Ab"
    assert texts(line, find_api_keys(line)) == ["sk-proj-Q7f3Kd92LmZx81PqRt5Vw0Ab"]
    for key in [
        "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        "xoxb-1234567890-abcdefghij",
        "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    ]:
        assert texts(key, find_api_keys(key)) == [key], key
    # unknown vendor: long, mixed-case, high entropy
    tok = "zQ8rT2vLp9XkW3mN7bH4cJ6fY1dS5gA0"
    assert texts(f"token {tok}", find_api_keys(f"token {tok}")) == [tok]
    assert [h.kind for h in find_api_keys("-----BEGIN OPENSSH PRIVATE KEY-----")] == ["private_key"]


def test_api_keys_ignore_ordinary_text():
    for line in [
        "Quarterly report checkout",
        "https://github.com/walidboulanouar/freefall",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "Running tests/test_proxy.py::test_streaming_passthrough",
    ]:
        assert list(find_api_keys(line)) == [], line


def test_emails():
    line = "Email jane.doe@example.com, cc ops+alerts@mail.example.org"
    assert texts(line, find_emails(line)) == ["jane.doe@example.com", "ops+alerts@mail.example.org"]


def test_scan_respects_enabled_list():
    line = "jane@example.com 4242 4242 4242 4242"
    assert {h.kind for h in scan(line, ["card"])} == {"card"}
    assert {h.kind for h in scan(line, ["card", "email"])} == {"card", "email"}

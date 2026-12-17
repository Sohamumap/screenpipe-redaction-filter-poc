from redact import redact_text, luhn, process

def test_luhn():
    assert luhn("4111111111111111") and not luhn("1234567890123456")

def test_card_only_when_luhn_valid():
    t, c = redact_text("Card 4111 1111 1111 1111 Order 1234 5678 9012 3456")
    assert "[CARD]" in t and "1234 5678 9012 3456" in t and c == {"card": 1}

def test_email_phone_key():
    t, c = redact_text("mail a.b@x.io call 415-555-0182 key ghp_abcdefghijklmnopqrstuvwxyz123456")
    assert c == {"email": 1, "api_key": 1, "phone": 1}

def test_otp_and_iban():
    assert redact_text("482913 is your verification code")[1] == {"otp": 1}
    assert redact_text("IBAN DE89 3704 0044 0532 0130 00")[1] == {"iban": 1}

def test_exclusions_drop_frames():
    kept, log = process([{"ts": "1", "app": "1Password", "text": "x"}, {"ts": "2", "app": "Chrome", "url": "https://www.mybank.com/a", "text": "x"},
                         {"ts": "3", "app": "Code", "url": None, "text": "hello"}])
    assert [l["action"] for l in log] == ["dropped", "dropped", "kept"] and len(kept) == 1

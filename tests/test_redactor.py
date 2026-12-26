from transcript_pii_redactor import (
    find_pii, luhn_valid, redact, verhoeff_check_digit, verhoeff_valid,
)


def kinds(text):
    return [f.kind for f in find_pii(text)]


def aadhaar(prefix="23456789012"):
    return prefix + verhoeff_check_digit(prefix)


def test_verhoeff_roundtrip_and_detects_typo():
    n = aadhaar()
    assert verhoeff_valid(n)
    bad = n[:-1] + str((int(n[-1]) + 1) % 10)
    assert not verhoeff_valid(bad)


def test_luhn_known_test_numbers():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_email_pan_ifsc():
    text = "mail me at asha.rao@example.com, PAN ABCDE1234F, branch SBIN0001234"
    assert kinds(text) == ["EMAIL", "PAN", "IFSC"]
    out, _ = redact(text)
    assert out == "mail me at [EMAIL], PAN [PAN], branch [IFSC]"


def test_indian_mobile_formats():
    for n in ["9876543210", "+91 98765 43210", "+91-9876543210", "098765 43210", "98765-43210"]:
        assert kinds(f"call {n} please") == ["PHONE"], n


def test_non_mobile_numbers_left_alone():
    assert kinds("order 12345 total 4999 rupees") == []
    assert kinds("landline 1234567890") == []  # starts with 1, not a mobile


def test_aadhaar_only_with_valid_checksum():
    good = aadhaar()
    spaced = f"{good[:4]} {good[4:8]} {good[8:]}"
    assert kinds(f"my aadhaar is {spaced}") == ["AADHAAR"]
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    assert kinds(f"reference {bad}") == []


def test_card_with_luhn():
    assert kinds("card 4111 1111 1111 1111 expiry soon") == ["CARD"]
    assert kinds("card 4111 1111 1111 1112") == []


def test_spoken_digits():
    text = "my number is nine eight seven six five four three two one zero thanks"
    out, fs = redact(text)
    assert [f.kind for f in fs] == ["SPOKEN_DIGITS"]
    assert out == "my number is [SPOKEN_DIGITS] thanks"


def test_short_spoken_digits_ignored():
    assert kinds("press one two three") == []


def test_spoken_with_oh_and_commas():
    text = "it is nine, eight, seven, six, five, four, three, two, one, oh ok"
    assert kinds(text) == ["SPOKEN_DIGITS"]


def test_overlap_keeps_one_finding():
    fs = find_pii("call +91 98765 43210 now")
    assert len(fs) == 1 and fs[0].text == "+91 98765 43210"


def test_custom_placeholder_and_text_preserved():
    out, _ = redact("hi a@b.co bye", {"EMAIL": "***"})
    assert out == "hi *** bye"
    assert redact("nothing here")[0] == "nothing here"



def test_lower_case_pan_is_redacted():
    out, found = redact("my pan is abcde1234f, please note it")
    assert [f.kind for f in found] == ["PAN"]
    assert out == "my pan is [PAN], please note it"


def test_mixed_case_pan_is_redacted():
    assert kinds("pan AbCdE1234f on file") == ["PAN"]


def test_lower_case_ifsc_is_redacted():
    out, found = redact("branch hdfc0001234 handles it")
    assert [f.kind for f in found] == ["IFSC"]
    assert out == "branch [IFSC] handles it"



def test_spoken_digits_in_hindi():
    text = "mera number hai नौ आठ सात छह पांच चार तीन दो एक शून्य"
    out, found = redact(text)
    assert [f.kind for f in found] == ["SPOKEN_DIGITS"]
    assert out == "mera number hai [SPOKEN_DIGITS]"


def test_spoken_digits_in_telugu():
    text = "నా నంబర్ తొమ్మిది ఎనిమిది ఏడు ఆరు ఐదు నాలుగు మూడు రెండు ఒకటి సున్నా"
    out, found = redact(text)
    assert [f.kind for f in found] == ["SPOKEN_DIGITS"]
    assert out == "నా నంబర్ [SPOKEN_DIGITS]"


def test_a_word_between_digit_words_breaks_the_run():
    assert kinds("नौ और आठ, बस इतना") == []


def test_dotted_mobile_number():
    for n in ["98765.43210", "+91 98765.43210"]:
        out, found = redact(f"call {n} please")
        assert [f.kind for f in found] == ["PHONE"], n
        assert out == "call [PHONE] please", n

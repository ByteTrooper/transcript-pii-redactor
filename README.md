# transcript-pii-redactor

Rule-based PII redaction for call transcripts, with Indian formats. Pure Python standard library.

## Why

Voice-agent transcripts are full of phone numbers, card numbers and ids, and speech-to-text often writes them as words ("nine eight seven six..."). Before transcripts go into logs, evals or a vendor tool, they need masking. This is a small, tested filter for the common cases.

## What it detects

| kind | rule |
|---|---|
| `EMAIL` | standard address pattern |
| `PHONE` | Indian mobile: optional `+91` or `0`, starts with 6-9, 10 digits, spaces, hyphens or dots allowed |
| `PAN` | 5 letters, 4 digits, 1 letter, any case |
| `IFSC` | 4 letters, `0`, 6 alphanumerics, any case |
| `AADHAAR` | 12 digits (spaces allowed) that pass the Verhoeff checksum |
| `CARD` | 13-19 digits (spaces or hyphens allowed) that pass the Luhn checksum |
| `SPOKEN_DIGITS` | 10 or more digit words in a row, in English, Hindi or Telugu ("nine eight ... oh"), commas allowed |

Checksums keep false positives down: a random 12-digit reference is not called an Aadhaar number, and a 16-digit order id is not called a card unless it passes Luhn.

## Use

```python
from transcript_pii_redactor import redact

text = "call me on +91 98765 43210 or asha@example.com"
clean, findings = redact(text)
print(clean)  # call me on [PHONE] or [EMAIL]
```

Custom placeholders: `redact(text, {"EMAIL": "***"})`. Each finding has `kind`, `start`, `end`, `text`.

## Run the tests

```
pip install pytest
pytest -q
```

All test data is synthetic (the card number is a public test number, the Aadhaar-style numbers are generated with the checksum).

## Limits

This is a rule-based filter, not a compliance tool. Do not treat it as a guarantee.

- Names, addresses and dates of birth are not detected.
- Spoken digits cover English, Hindi and Telugu digit words. Other languages, digits split across turns, and runs with a word in between ("nine and eight") are missed.
- A valid-looking number that fails its checksum (a mistyped or mis-transcribed Aadhaar or card) is not masked. That is a trade-off for fewer false positives.
- Landline numbers are not covered.
- PAN and IFSC patterns are matched in either case, because speech-to-text
  writes them both ways, and they can match other codes with the same shape.
  Masking a harmless code is the price of not leaking a real one.
- Not tested on real transcripts.

License: MIT

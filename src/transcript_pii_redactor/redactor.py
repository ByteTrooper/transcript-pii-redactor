"""Rule-based PII redaction for call transcripts, with Indian formats.

Detects: email, Indian mobile numbers, PAN, Aadhaar (Verhoeff checksum),
payment card numbers (Luhn checksum), IFSC codes, and digit strings that were
spoken word by word ("nine eight seven six ...") as speech-to-text often
writes them.

Checksums keep false positives down: a random 12-digit number is only called an
Aadhaar number if it passes Verhoeff, and a 16-digit number only a card if it
passes Luhn.

This is a rule-based filter, not a guarantee. See the README limits.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, List, Optional

# --- checksums -------------------------------------------------------------

_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(number: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --- detectors -------------------------------------------------------------

_DIGIT_WORDS = {
    # English
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
    # Hindi, including the spellings that differ by anusvara or chandrabindu
    "शून्य": "0", "ज़ीरो": "0", "जीरो": "0",
    "एक": "1", "दो": "2", "तीन": "3", "चार": "4",
    "पांच": "5", "पाँच": "5", "छह": "6", "छे": "6",
    "सात": "7", "आठ": "8", "नौ": "9",
    # Telugu
    "సున్నా": "0", "ఒకటి": "1", "రెండు": "2", "మూడు": "3", "నాలుగు": "4",
    "ఐదు": "5", "ఆరు": "6", "ఏడు": "7", "ఎనిమిది": "8", "తొమ్మిది": "9",
}

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# Case-insensitive on purpose: speech-to-text and people write these in lower
# case, and a redactor that only knows upper case leaks the ones that are not.
PAN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.IGNORECASE)
IFSC = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.IGNORECASE)
PHONE = re.compile(r"(?<![\d])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s.\-]?\d{5}(?!\d)")
LONG_DIGITS = re.compile(r"(?<!\d)\d(?:[ -]?\d){11,18}(?!\d)")  # 12 to 19 digits, spaces/hyphens allowed
# A digit word can be Devanagari or Telugu, where a vowel sign is a combining
# mark rather than a letter, so a regex \b cannot see the word boundary. The
# scanner below walks word characters instead, which works in any script.
_SEPARATORS = " \t\n,-"


@dataclass
class Finding:
    kind: str
    start: int
    end: int
    text: str


def _is_word_char(char: str) -> bool:
    return char.isalnum() or unicodedata.category(char).startswith("M")


def _spoken_runs(text: str) -> List[tuple]:
    """Spans of consecutive digit words, with the digits they spell out.

    Only whitespace, commas and hyphens may sit between the words of one run,
    so "नौ, आठ" is one run and "नौ और आठ" is two.
    """
    runs = []
    i, n = 0, len(text)
    start: Optional[int] = None
    digits: List[str] = []
    last_end = 0
    while i < n:
        char = text[i]
        if _is_word_char(char):
            j = i
            while j < n and _is_word_char(text[j]):
                j += 1
            digit = _DIGIT_WORDS.get(text[i:j].lower())
            if digit is None:
                if start is not None:
                    runs.append((start, last_end, "".join(digits)))
                    start, digits = None, []
            else:
                if start is None:
                    start, digits = i, []
                digits.append(digit)
                last_end = j
            i = j
            continue
        if start is not None and char not in _SEPARATORS:
            runs.append((start, last_end, "".join(digits)))
            start, digits = None, []
        i += 1
    if start is not None:
        runs.append((start, last_end, "".join(digits)))
    return runs


def _classify_digits(digits: str) -> Optional[str]:
    if len(digits) == 12 and digits[0] in "23456789" and verhoeff_valid(digits):
        return "AADHAAR"
    if 13 <= len(digits) <= 19 and luhn_valid(digits):
        return "CARD"
    return None


def find_pii(text: str) -> List[Finding]:
    found: List[Finding] = []
    for kind, rx in (("EMAIL", EMAIL), ("PAN", PAN), ("IFSC", IFSC)):
        for m in rx.finditer(text):
            found.append(Finding(kind, m.start(), m.end(), m.group()))
    for m in LONG_DIGITS.finditer(text):
        kind = _classify_digits(re.sub(r"\D", "", m.group()))
        if kind:
            found.append(Finding(kind, m.start(), m.end(), m.group()))
    for m in PHONE.finditer(text):
        found.append(Finding("PHONE", m.start(), m.end(), m.group()))
    for start, end, digits in _spoken_runs(text):
        if len(digits) >= 10:
            found.append(Finding("SPOKEN_DIGITS", start, end, text[start:end]))
    return _resolve(found)


def _resolve(found: List[Finding]) -> List[Finding]:
    """Drop overlaps: keep the earliest, and the longest when starts tie."""
    found.sort(key=lambda f: (f.start, -(f.end - f.start)))
    out: List[Finding] = []
    for f in found:
        if out and f.start < out[-1].end:
            continue
        out.append(f)
    return out


def redact(text: str, placeholders: Optional[Dict[str, str]] = None) -> tuple[str, List[Finding]]:
    """Return (redacted text, findings). Placeholders default to "[KIND]"."""
    findings = find_pii(text)
    parts: List[str] = []
    pos = 0
    for f in findings:
        parts.append(text[pos:f.start])
        parts.append((placeholders or {}).get(f.kind, f"[{f.kind}]"))
        pos = f.end
    parts.append(text[pos:])
    return "".join(parts), findings

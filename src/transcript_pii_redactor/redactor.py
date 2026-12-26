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
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_W = "|".join(_DIGIT_WORDS)

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# Case-insensitive on purpose: speech-to-text and people write these in lower
# case, and a redactor that only knows upper case leaks the ones that are not.
PAN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.IGNORECASE)
IFSC = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.IGNORECASE)
PHONE = re.compile(r"(?<![\d])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
LONG_DIGITS = re.compile(r"(?<!\d)\d(?:[ -]?\d){11,18}(?!\d)")  # 12 to 19 digits, spaces/hyphens allowed
SPOKEN = re.compile(rf"\b(?:(?:{_W})(?:[\s,-]+|\b)){{6,}}", re.IGNORECASE)


@dataclass
class Finding:
    kind: str
    start: int
    end: int
    text: str


def _spoken_to_digits(s: str) -> str:
    return "".join(_DIGIT_WORDS[w.lower()] for w in re.findall(_W, s, re.IGNORECASE))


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
    for m in SPOKEN.finditer(text):
        digits = _spoken_to_digits(m.group())
        if len(digits) >= 10:
            raw = m.group().rstrip(" ,-")
            found.append(Finding("SPOKEN_DIGITS", m.start(), m.start() + len(raw), raw))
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

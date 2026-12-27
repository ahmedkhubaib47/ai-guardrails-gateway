"""Personally identifiable information detection and redaction.

Detectors are deliberately conservative about *shape* and strict about
*validity*: a card number must pass the Luhn check, an IBAN must pass the
mod-97 check, and an SSN-shaped string must have a plausible area, group,
and serial. That keeps order numbers and reference codes from being
redacted while still catching real identifiers. Every finding records the
span and type only -- never the matched value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .policy import Finding


@dataclass(frozen=True)
class PiiMatch:
    kind: str
    start: int
    end: int
    confidence: float


_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# US numbers with optional +1, plus international numbers with country code.
_PHONE = re.compile(
    r"(?<!\d)(?:\+1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
    r"|(?<!\d)\+\d{1,3}[\s.-]\d{3,5}[\s.-]\d{4,6}(?!\d)"
)
_SSN = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")


def luhn_valid(digits: str) -> bool:
    """Return True when a digit string passes the Luhn checksum."""
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_valid(candidate: str) -> bool:
    """Return True when an IBAN passes the ISO 13616 mod-97 check."""
    compact = candidate.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34 or not compact[:2].isalpha():
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    if not numeric.isdigit():
        return False
    remainder = 0
    for ch in numeric:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


def ssn_plausible(area: str, group: str, serial: str) -> bool:
    """Apply SSA assignment rules: no 000/666/900-999 area, no zero parts."""
    a, g, s = int(area), int(group), int(serial)
    return a not in (0, 666) and a < 900 and g != 0 and s != 0


def _card_issuer_plausible(digits: str) -> bool:
    # Major issuer prefixes; avoids flagging arbitrary Luhn-passing numbers
    # such as some tracking identifiers.
    if digits.startswith("4") and len(digits) in (13, 16, 19):
        return True
    if len(digits) == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720):
        return True
    if len(digits) == 15 and digits[:2] in ("34", "37"):
        return True
    if len(digits) == 16 and (digits[:4] == "6011" or digits[:2] == "65"):
        return True
    return False


def find_pii(text: str) -> list[PiiMatch]:
    """Return non-overlapping PII matches, longest/highest-confidence first."""
    candidates: list[PiiMatch] = []

    for m in _EMAIL.finditer(text):
        candidates.append(PiiMatch("email", m.start(), m.end(), 0.98))
    for m in _IBAN.finditer(text):
        if iban_valid(m.group()):
            candidates.append(PiiMatch("iban", m.start(), m.end(), 0.97))
    for m in _CARD.finditer(text):
        digits = re.sub(r"[ -]", "", m.group())
        if luhn_valid(digits) and _card_issuer_plausible(digits):
            candidates.append(PiiMatch("credit_card", m.start(), m.end(), 0.96))
    for m in _SSN.finditer(text):
        if ssn_plausible(m.group(1), m.group(2), m.group(3)):
            candidates.append(PiiMatch("ssn", m.start(), m.end(), 0.93))
    for m in _PHONE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 10 <= len(digits) <= 15:
            candidates.append(PiiMatch("phone", m.start(), m.end(), 0.88))

    # Resolve overlaps: prefer higher confidence, then the longer span.
    candidates.sort(key=lambda c: (-c.confidence, -(c.end - c.start), c.start))
    accepted: list[PiiMatch] = []
    for cand in candidates:
        if any(cand.start < a.end and a.start < cand.end for a in accepted):
            continue
        accepted.append(cand)
    return sorted(accepted, key=lambda c: c.start)


def pii_findings(text: str) -> list[Finding]:
    return [
        Finding(
            category="pii",
            kind=m.kind,
            reason_code=f"PII_{m.kind.upper()}",
            message=f"Detected {m.kind.replace('_', ' ')} in text",
            score=m.confidence,
            span=(m.start, m.end),
        )
        for m in find_pii(text)
    ]


def redact(text: str, matches: list[PiiMatch] | None = None) -> str:
    """Replace each PII span with a typed placeholder, preserving the rest."""
    matches = find_pii(text) if matches is None else matches
    out: list[str] = []
    cursor = 0
    for m in sorted(matches, key=lambda x: x.start):
        out.append(text[cursor : m.start])
        out.append(f"[REDACTED:{m.kind.upper()}]")
        cursor = m.end
    out.append(text[cursor:])
    return "".join(out)

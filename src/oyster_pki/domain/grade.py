from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.lint import Finding
from oyster_pki.domain.tls_constants import (
    GRADE_DEFAULT,
    GRADE_FAIL,
    GRADE_FOR_ERROR,
    GRADE_FOR_WARNING,
    GRADE_TOP,
    GRADES,
)

_FAIL_CODES = (
    "expired not-yet-valid name-mismatch untrusted weak-key weak-signature revoked leaf-is-ca "
    "kx-export kx-anon auth-none enc-null enc-des accepts-null accepts-anon accepts-export"
)
_C_CODES = "enc-rc4 enc-3des mac-md5 enc-weak-bits accepts-rc4"
_B_CODES = "proto-tls1.0 proto-tls1.1 kx-nofs accepts-3des order"
_A_MINUS_CODES = "no-tls13 enc-cbc strict"
_NO_CAP_CODES = (
    "hsts-missing hsts-short accepts-cbc accepts-nofs self-signed expiring os-trust untested "
    "revocation-unknown revocation-unverified revocation-failed no-sct"
)
CAPS: dict[str, str] = {
    **dict.fromkeys(_FAIL_CODES.split(), GRADE_FAIL),
    **dict.fromkeys(_C_CODES.split(), "C"),
    **dict.fromkeys(_B_CODES.split(), "B"),
    **dict.fromkeys(_A_MINUS_CODES.split(), "A-"),
    **dict.fromkeys(_NO_CAP_CODES.split(), GRADE_DEFAULT),
}
_A_PLUS_NEEDS = "hsts"
_SEVERITY_DEFAULT = {Severity.ERROR: GRADE_FOR_ERROR, Severity.WARNING: GRADE_FOR_WARNING}
_GRADE_KIND = {"A+": Severity.OK, "A": Severity.OK, "A-": Severity.OK, "B": Severity.WARNING}


@dataclass(frozen=True)
class Grade:
    letter: str
    reasons: tuple[str, ...]
    untested: int

    @property
    def severity(self) -> Severity:
        return _GRADE_KIND.get(self.letter, Severity.ERROR)


def _cap(finding: Finding) -> str:
    if finding.code in CAPS:
        return CAPS[finding.code]
    return _SEVERITY_DEFAULT.get(finding.severity, GRADE_DEFAULT)


def _rank(letter: str) -> int:
    return GRADES.index(letter)


def grade(findings: Iterable[Finding], untested: int = 0) -> Grade:
    """Overall letter: each finding caps the grade; A+ needs a strong HSTS and nothing capped."""
    items = list(findings)
    letter = GRADE_DEFAULT
    reasons: list[str] = []
    for finding in items:
        cap = _cap(finding)
        if _rank(cap) > _rank(GRADE_DEFAULT):
            reasons.append(f"{cap}: {finding.message}")
            letter = cap if _rank(cap) > _rank(letter) else letter
    codes = {f.code for f in items}
    if letter == GRADE_DEFAULT and _A_PLUS_NEEDS in codes and "no-tls13" not in codes:
        letter = GRADE_TOP
    ordered = sorted(reasons, key=lambda text: -_rank(text.split(":", 1)[0]))
    return Grade(letter, tuple(ordered), untested)

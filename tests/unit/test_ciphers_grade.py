from __future__ import annotations

import pytest

from oyster_pki.domain.ciphers import rate_suite, split_suite
from oyster_pki.domain.constants import Severity
from oyster_pki.domain.grade import grade
from oyster_pki.domain.lint import Finding


@pytest.mark.parametrize(
    ("name", "kx", "auth", "enc", "mac"),
    [
        ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "RSA", "AES128-GCM", "AEAD"),
        ("ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE", "ECDSA", "CHACHA20-POLY1305", "AEAD"),
        ("DHE-RSA-AES256-SHA256", "DHE", "RSA", "AES256", "HMAC-SHA256"),
        ("AES256-SHA", "RSA", "RSA", "AES256", "HMAC-SHA1"),
        ("DES-CBC3-SHA", "RSA", "RSA", "3DES-CBC", "HMAC-SHA1"),
        ("ADH-AES128-SHA", "DH (anonymous)", "none", "AES128", "HMAC-SHA1"),
        ("ECDH-ECDSA-AES128-SHA", "ECDH (static)", "ECDSA", "AES128", "HMAC-SHA1"),
        ("PSK-AES128-GCM-SHA256", "PSK", "PSK", "AES128-GCM", "AEAD"),
        ("RSA-PSK-AES128-CBC-SHA256", "RSA-PSK", "PSK", "AES128-CBC", "HMAC-SHA256"),
        ("TLS_AES_256_GCM_SHA384", "ECDHE/DHE (TLS 1.3)", "certificate", "AES-256-GCM", "AEAD"),
    ],
)
def test_split_suite_both_naming_forms(name: str, kx: str, auth: str, enc: str, mac: str) -> None:
    split = split_suite(name)

    assert (split.kx, split.auth, split.enc, split.mac) == (kx, auth, enc, mac)


def test_tls13_uses_the_certificate_key_for_authentication() -> None:
    assert split_suite("TLS_CHACHA20_POLY1305_SHA256", "EC secp256r1").auth == "EC secp256r1"


def test_modern_suite_has_no_problems() -> None:
    rating = rate_suite("ECDHE-RSA-AES256-GCM-SHA384", 256)

    assert rating.forward_secret
    assert rating.problems == []
    assert {p.severity for p in rating.parts} == {Severity.OK}


@pytest.mark.parametrize(
    ("name", "bits", "codes"),
    [
        ("AES128-SHA", 128, {"kx-nofs", "enc-cbc"}),
        ("RC4-MD5", 128, {"kx-nofs", "enc-rc4", "mac-md5"}),
        ("DES-CBC3-SHA", 112, {"kx-nofs", "enc-3des"}),
        ("EXP-RC4-MD5", 40, {"kx-export", "enc-rc4", "mac-md5"}),
        ("ADH-AES256-GCM-SHA384", 256, {"kx-anon", "auth-none"}),
        ("ECDHE-RSA-NULL-SHA", 0, {"enc-null"}),
        ("DHE-DSS-AES128-GCM-SHA256", 128, {"auth-dsa"}),
        ("ECDHE-RSA-CAMELLIA64-GCM-SHA256", 64, {"enc-weak-bits"}),
    ],
)
def test_weak_parts_are_flagged(name: str, bits: int, codes: set[str]) -> None:
    assert {p.code for p in rate_suite(name, bits).problems} == codes


def _f(code: str, severity: Severity = Severity.WARNING) -> Finding:
    return Finding(severity, code, code)


@pytest.mark.parametrize(
    ("codes", "letter"),
    [
        ([], "A"),
        (["hsts"], "A+"),
        (["hsts", "no-tls13"], "A-"),
        (["hsts", "proto-tls1.0"], "B"),
        (["kx-nofs", "enc-cbc"], "B"),
        (["enc-rc4"], "C"),
        (["accepts-rc4", "proto-tls1.1"], "C"),
        (["untrusted"], "F"),
        (["revoked", "hsts"], "F"),
        (["accepts-nofs", "accepts-cbc", "hsts-missing"], "A"),
    ],
)
def test_grade_caps(codes: list[str], letter: str) -> None:
    findings = [_f(code, Severity.OK if code == "hsts" else Severity.WARNING) for code in codes]

    assert grade(findings).letter == letter


def test_unknown_codes_fall_back_to_their_severity() -> None:
    assert grade([_f("something-odd", Severity.ERROR)]).letter == "C"
    assert grade([_f("something-odd", Severity.WARNING)]).letter == "A-"
    assert grade([_f("something-odd", Severity.INFO)]).letter == "A"


def test_reasons_are_worst_first_and_untested_is_kept() -> None:
    result = grade([_f("no-tls13"), _f("expired", Severity.ERROR)], untested=3)

    assert result.letter == "F"
    assert result.reasons[0].startswith("F:")
    assert result.untested == 3
    assert result.severity == Severity.ERROR


def test_grade_severity_bands() -> None:
    assert grade([_f("hsts", Severity.OK)]).severity == Severity.OK
    assert grade([_f("kx-nofs")]).severity == Severity.WARNING

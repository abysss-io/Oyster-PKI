from __future__ import annotations

from datetime import date

import pytest

from oyster_pki.domain.constants import (
    GENERATOR_AMBIGUOUS,
    GENERATOR_SYMBOLS,
    PasswordStrength,
    VaultEntryKind,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.passwords import GeneratorOptions, estimate, generate
from oyster_pki.domain.records import Record, otp_now, parse_otp
from oyster_pki.domain.vault import check_entry_name
from oyster_pki.features.vault.records import build_record

# RFC 6238 appendix B test secret ("12345678901234567890") and its SHA1 code at t=59.
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
RFC_CODE_AT_59 = "94287082"


def test_generator_honours_classes_and_length() -> None:
    value = generate(GeneratorOptions(length=40, symbols=False))
    assert len(value) == 40
    assert not any(c in GENERATOR_SYMBOLS for c in value)
    assert not any(c in GENERATOR_AMBIGUOUS for c in value)
    assert any(c.isdigit() for c in value) and any(c.isupper() for c in value)


def test_generator_rejects_bad_options() -> None:
    with pytest.raises(InputError, match="class"):
        generate(GeneratorOptions(lower=False, upper=False, digits=False, symbols=False))
    with pytest.raises(InputError, match="length"):
        generate(GeneratorOptions(length=4))


def test_strength_levels() -> None:
    assert estimate("").level == PasswordStrength.POOR
    assert estimate("password").level == PasswordStrength.POOR
    assert estimate("aaaaaaaaaaaaaaaaaaaa").bits < estimate("abcdefghijklmnopqrst").bits
    assert estimate(generate(GeneratorOptions(length=24))).level == PasswordStrength.EXCELLENT


def test_otp_secret_and_uri() -> None:
    spec = parse_otp("otpauth://totp/Acme:alice?secret=" + RFC_SECRET + "&digits=8&period=30")
    assert otp_now(spec, 59) == (RFC_CODE_AT_59, 1)
    bare = parse_otp(RFC_SECRET.lower())
    assert bare.digits == 6 and bare.secret == RFC_SECRET
    sha256 = parse_otp(f"otpauth://totp/x?secret={RFC_SECRET}&algorithm=sha256")
    assert sha256.algorithm == "SHA256" and len(otp_now(sha256, 0)[0]) == 6


@pytest.mark.parametrize(
    "bad",
    [
        "not base32 !",
        "",
        "otpauth://hotp/x?secret=" + RFC_SECRET,
        "otpauth://totp/x?secret=A&algorithm=MD5",
    ],
)
def test_otp_rejects_bad_setups(bad: str) -> None:
    with pytest.raises(InputError):
        parse_otp(bad)


def test_record_model_rules() -> None:
    record = build_record({"tags": [" ops ", "ops", "", "db"], "expires": "2020-01-01"})
    assert record.tags == ("ops", "db")
    assert record.expired(date(2020, 1, 1)) and not Record().expired(date(2020, 1, 1))
    with pytest.raises(InputError, match="fields"):
        build_record({"fields": [{"name": "Pin", "value": "1"}, {"name": "pin", "value": "2"}]})
    with pytest.raises(InputError, match="expires"):
        build_record({"expires": "soon"})


def test_entry_names_allow_titles_with_spaces() -> None:
    assert check_entry_name("Servers/DB primary old", VaultEntryKind.RECORD)
    assert check_entry_name("Café/Wi-Fi", VaultEntryKind.RECORD)
    for bad in (" lead", "trail ", "a//b", "x/ /y", "_hidden", "a/(b)"):
        with pytest.raises(InputError):
            check_entry_name(bad, VaultEntryKind.RECORD)

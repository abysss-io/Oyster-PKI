from __future__ import annotations

import secrets
from itertools import combinations

import pytest

from oyster_pki.domain.constants import RECOVERY_CODE_COUNT, TOTP_PERIOD
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.factors import (
    TotpConfig,
    key_file_id,
    match_recovery,
    new_key_file,
    new_recovery_codes,
    new_totp_secret,
    parse_key_file,
    provisioning_uri,
    recovery_hash,
    render_key_file,
    totp_code,
    verify_totp,
)
from oyster_pki.domain.shamir import Share, combine, split

NOW = 1_800_000_000.0


@pytest.mark.parametrize(("count", "threshold"), [(2, 2), (3, 2), (4, 3), (5, 5)])
def test_every_threshold_subset_recovers_the_secret(count: int, threshold: int) -> None:
    secret = secrets.token_bytes(32)
    shares = split(secret, count, threshold)

    for size in range(threshold, count + 1):
        for subset in combinations(shares, size):
            assert combine(list(subset)) == secret


def test_fewer_shares_than_threshold_reveal_nothing_useful() -> None:
    secret = secrets.token_bytes(32)
    shares = split(secret, 3, 3)

    assert all(combine(list(pair)) != secret for pair in combinations(shares, 2))


def test_share_serialization_roundtrip() -> None:
    share = split(b"\x01\x02", 2, 2)[1]

    assert Share.from_bytes(share.to_bytes()) == share


@pytest.mark.parametrize(("count", "threshold"), [(2, 3), (1, 0), (256, 2)])
def test_split_rejects_bad_parameters(count: int, threshold: int) -> None:
    with pytest.raises(InputError):
        split(b"x", count, threshold)


def test_combine_rejects_duplicate_shares() -> None:
    share = split(b"secret", 2, 2)[0]

    with pytest.raises(InputError):
        combine([share, share])


def test_totp_accepts_neighbouring_steps_only() -> None:
    config = TotpConfig(secret=new_totp_secret())

    assert verify_totp(config, totp_code(config.secret, NOW), NOW)
    assert verify_totp(config, totp_code(config.secret, NOW - TOTP_PERIOD), NOW)
    assert not verify_totp(config, totp_code(config.secret, NOW - 3 * TOTP_PERIOD), NOW)


@pytest.mark.parametrize("code", ["", "12345", "abcdef", "1234567"])
def test_totp_rejects_malformed_codes(code: str) -> None:
    assert not verify_totp(TotpConfig(secret=new_totp_secret()), code, NOW)


def test_rfc6238_vector() -> None:
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    assert totp_code(secret, 59) == "287082"


def test_provisioning_uri_names_issuer() -> None:
    uri = provisioning_uri("ABC", "lab workspace")

    assert uri.startswith("otpauth://totp/Oyster%3Alab%20workspace?secret=ABC&issuer=Oyster")


def test_recovery_codes_match_once_normalized() -> None:
    codes = new_recovery_codes()
    config = TotpConfig(secret="AAAA", recovery=tuple(recovery_hash(c) for c in codes))

    assert len(set(codes)) == RECOVERY_CODE_COUNT
    assert match_recovery(config, codes[0].lower().replace("-", " ")) == recovery_hash(codes[0])
    assert match_recovery(config, "ZZZZZ-ZZZZZ") is None
    assert match_recovery(config, "123456") is None


def test_key_file_roundtrip_and_id() -> None:
    secret = new_key_file()

    assert parse_key_file(render_key_file(secret)) == secret
    assert key_file_id(secret) != key_file_id(new_key_file())


@pytest.mark.parametrize(
    "text", ["", "hello\n", "OYSTER VAULT KEY FILE v1\nzz\n", "OYSTER VAULT KEY FILE v1\nabcd\n"]
)
def test_damaged_key_files_rejected(text: str) -> None:
    with pytest.raises(InputError):
        parse_key_file(text)

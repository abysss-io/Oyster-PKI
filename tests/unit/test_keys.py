from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519

from oyster_pki.domain.constants import INTRINSIC_HASH_ALGOS, HashAlgo, KeyAlgo
from oyster_pki.domain.errors import InputError, UnsupportedError, WrongPassphraseError
from oyster_pki.domain.keys import (
    generate_key,
    key_algo_of,
    load_private_key,
    private_key_pem,
    same_public_key,
    signing_hash,
)

FAST = [a for a in KeyAlgo if a not in (KeyAlgo.RSA_3072, KeyAlgo.RSA_4096)]


@pytest.mark.parametrize("algo", FAST)
def test_generate_and_identify(algo: KeyAlgo) -> None:
    key = generate_key(algo)

    assert key_algo_of(key.public_key()) == algo


@pytest.mark.parametrize("algo", [KeyAlgo.EC_P256, KeyAlgo.ML_DSA_44, KeyAlgo.ED25519])
def test_encrypted_pem_roundtrip(algo: KeyAlgo) -> None:
    key = generate_key(algo)

    pem = private_key_pem(key, b"secret-pass")

    assert b"ENCRYPTED" in pem
    assert same_public_key(load_private_key(pem, b"secret-pass").public_key(), key.public_key())


def test_unencrypted_pem() -> None:
    pem = private_key_pem(generate_key(KeyAlgo.EC_P256), None)

    assert b"ENCRYPTED" not in pem
    assert load_private_key(pem, None)


def test_wrong_and_missing_passphrase() -> None:
    pem = private_key_pem(generate_key(KeyAlgo.EC_P256), b"right")

    with pytest.raises(WrongPassphraseError):
        load_private_key(pem, b"wrong")
    with pytest.raises(WrongPassphraseError):
        load_private_key(pem, None)


def test_rejects_non_signing_key() -> None:
    from cryptography.hazmat.primitives import serialization

    pem = x25519.X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )

    with pytest.raises(InputError):
        load_private_key(pem, None)


def test_signing_hash() -> None:
    assert isinstance(signing_hash(KeyAlgo.EC_P256, HashAlgo.SHA384), hashes.SHA384)
    for algo in INTRINSIC_HASH_ALGOS:
        assert signing_hash(algo, HashAlgo.SHA256) is None


def test_unsupported_public_keys() -> None:
    with pytest.raises(UnsupportedError):
        key_algo_of(x25519.X25519PrivateKey.generate().public_key())
    with pytest.raises(UnsupportedError):
        key_algo_of(object())


def test_same_public_key_false_for_different_keys() -> None:
    a, b = generate_key(KeyAlgo.EC_P256), generate_key(KeyAlgo.EC_P256)

    assert not same_public_key(a.public_key(), b.public_key())

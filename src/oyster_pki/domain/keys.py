from __future__ import annotations

from collections.abc import Callable
from typing import cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
    CertificatePublicKeyTypes,
)

from oyster_pki.domain.constants import INTRINSIC_HASH_ALGOS, HashAlgo, KeyAlgo
from oyster_pki.domain.errors import InputError, UnsupportedError, WrongPassphraseError

PrivateKey = CertificateIssuerPrivateKeyTypes
PublicKey = CertificatePublicKeyTypes

RSA_PUBLIC_EXPONENT = 65537
_RSA_BITS = {KeyAlgo.RSA_2048: 2048, KeyAlgo.RSA_3072: 3072, KeyAlgo.RSA_4096: 4096}
_CURVES: dict[KeyAlgo, Callable[[], ec.EllipticCurve]] = {
    KeyAlgo.EC_P256: ec.SECP256R1,
    KeyAlgo.EC_P384: ec.SECP384R1,
    KeyAlgo.EC_P521: ec.SECP521R1,
}
_CURVE_NAMES = {curve().name: algo for algo, curve in _CURVES.items()}
_OTHER: dict[KeyAlgo, Callable[[], PrivateKey]] = {
    KeyAlgo.ED25519: ed25519.Ed25519PrivateKey.generate,
    KeyAlgo.ED448: ed448.Ed448PrivateKey.generate,
    KeyAlgo.ML_DSA_44: mldsa.MLDSA44PrivateKey.generate,
    KeyAlgo.ML_DSA_65: mldsa.MLDSA65PrivateKey.generate,
    KeyAlgo.ML_DSA_87: mldsa.MLDSA87PrivateKey.generate,
}
_PUBLIC_TYPES: tuple[tuple[type, KeyAlgo], ...] = (
    (ed25519.Ed25519PublicKey, KeyAlgo.ED25519),
    (ed448.Ed448PublicKey, KeyAlgo.ED448),
    (mldsa.MLDSA44PublicKey, KeyAlgo.ML_DSA_44),
    (mldsa.MLDSA65PublicKey, KeyAlgo.ML_DSA_65),
    (mldsa.MLDSA87PublicKey, KeyAlgo.ML_DSA_87),
)
SignatureHash = hashes.SHA256 | hashes.SHA384 | hashes.SHA512
_HASHES: dict[HashAlgo, Callable[[], SignatureHash]] = {
    HashAlgo.SHA256: hashes.SHA256,
    HashAlgo.SHA384: hashes.SHA384,
    HashAlgo.SHA512: hashes.SHA512,
}


def generate_key(algo: KeyAlgo) -> PrivateKey:
    if algo in _RSA_BITS:
        return rsa.generate_private_key(RSA_PUBLIC_EXPONENT, _RSA_BITS[algo])
    if algo in _CURVES:
        return ec.generate_private_key(_CURVES[algo]())
    return _OTHER[algo]()


def key_algo_of(public_key: object) -> KeyAlgo:
    if isinstance(public_key, rsa.RSAPublicKey):
        return _rsa_algo(public_key.key_size)
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name not in _CURVE_NAMES:
            raise UnsupportedError(f"Unsupported curve {public_key.curve.name}")
        return _CURVE_NAMES[public_key.curve.name]
    for cls, algo in _PUBLIC_TYPES:
        if isinstance(public_key, cls):
            return algo
    raise UnsupportedError(f"Unsupported key type {type(public_key).__name__}")


def _rsa_algo(bits: int) -> KeyAlgo:
    for algo, size in _RSA_BITS.items():
        if size == bits:
            return algo
    raise UnsupportedError(f"Unsupported RSA key size {bits}")


def signing_hash(algo: KeyAlgo, hash_algo: HashAlgo) -> SignatureHash | None:
    if algo in INTRINSIC_HASH_ALGOS:
        return None
    return _HASHES[hash_algo]()


def private_key_pem(key: PrivateKey, passphrase: bytes | None) -> bytes:
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )


def load_private_key(data: bytes, passphrase: bytes | None) -> PrivateKey:
    try:
        key = serialization.load_pem_private_key(data, passphrase)
    except TypeError as exc:
        raise WrongPassphraseError("Key is encrypted: a passphrase is required") from exc
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise WrongPassphraseError("Wrong passphrase or corrupt key") from exc
    if not isinstance(key, _issuer_key_types()):
        raise InputError(f"Unsupported private key type {type(key).__name__}")
    return cast(PrivateKey, key)


def _issuer_key_types() -> tuple[type, ...]:
    return (
        rsa.RSAPrivateKey,
        ec.EllipticCurvePrivateKey,
        ed25519.Ed25519PrivateKey,
        ed448.Ed448PrivateKey,
        mldsa.MLDSA44PrivateKey,
        mldsa.MLDSA65PrivateKey,
        mldsa.MLDSA87PrivateKey,
    )


def public_der(public_key: PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def same_public_key(a: PublicKey, b: PublicKey) -> bool:
    return public_der(a) == public_der(b)

from __future__ import annotations

from cryptography import x509

from oyster_pki.domain.builder import Issuer, new_serial, validity_window
from oyster_pki.domain.constants import HashAlgo
from oyster_pki.domain.keys import PublicKey, key_algo_of, signing_hash

_RECOMPUTED = (x509.SubjectKeyIdentifier, x509.AuthorityKeyIdentifier)


def original_days(cert: x509.Certificate) -> int:
    return max(1, (cert.not_valid_after_utc - cert.not_valid_before_utc).days)


def renew_certificate(
    old: x509.Certificate, subject_key: PublicKey, issuer: Issuer, days: int | None
) -> tuple[x509.Certificate, str | None]:
    start, end, cap = validity_window(days or original_days(old), issuer.certificate)
    builder = (
        x509.CertificateBuilder()
        .subject_name(old.subject)
        .issuer_name(issuer.name or old.subject)
        .public_key(subject_key)
        .serial_number(new_serial())
        .not_valid_before(start)
        .not_valid_after(end)
    )
    builder = _with_extensions(builder, old, subject_key, issuer)
    algo = key_algo_of(issuer.key.public_key())
    cert = builder.sign(issuer.key, signing_hash(algo, _hash_of(old)))
    return cert, cap


def _with_extensions(
    builder: x509.CertificateBuilder, old: x509.Certificate, subject_key: PublicKey, issuer: Issuer
) -> x509.CertificateBuilder:
    for ext in old.extensions:
        if not isinstance(ext.value, _RECOMPUTED):
            builder = builder.add_extension(ext.value, critical=ext.critical)
    ski = x509.SubjectKeyIdentifier.from_public_key(subject_key)
    issuer_ski = issuer.ski or ski
    return builder.add_extension(ski, critical=False).add_extension(
        x509.AuthorityKeyIdentifier(issuer_ski.digest, None, None), critical=False
    )


def _hash_of(cert: x509.Certificate) -> HashAlgo:
    algorithm = cert.signature_hash_algorithm
    name = algorithm.name if algorithm else HashAlgo.SHA256.value
    return HashAlgo(name) if name in HashAlgo._value2member_map_ else HashAlgo.SHA256

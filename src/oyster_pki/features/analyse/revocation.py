from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

from oyster_pki.domain.errors import InputError
from oyster_pki.domain.tls_constants import (
    CRL_MAX_BYTES,
    OCSP_MAX_BYTES,
    REVOCATION_CLOCK_SKEW_SECONDS,
    REVOCATION_TIMEOUT_SECONDS,
    RevocationState,
)
from oyster_pki.features.analyse.fetch import fetch_url
from oyster_pki.features.analyse.trust import issued_by

_OCSP_TYPE = "application/ocsp-request"
_SKEW = timedelta(seconds=REVOCATION_CLOCK_SKEW_SECONDS)


@dataclass(frozen=True)
class RevocationResult:
    state: RevocationState
    method: str
    detail: str


def _verify(
    key: object, signature: bytes, data: bytes, algorithm: hashes.HashAlgorithm | None
) -> bool:
    try:
        if isinstance(key, rsa.RSAPublicKey) and algorithm is not None:
            key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey) and algorithm is not None:
            key.verify(signature, data, ec.ECDSA(algorithm))
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(signature, data)
        else:
            return False
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def _delegated(response: ocsp.OCSPResponse, issuer: x509.Certificate) -> x509.Certificate | None:
    for cert in response.certificates:
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            continue
        if ExtendedKeyUsageOID.OCSP_SIGNING in eku and issued_by(cert, issuer):
            return cert
    return None


def ocsp_signed(response: ocsp.OCSPResponse, issuer: x509.Certificate) -> bool:
    """Signed by the issuer itself or by a responder it delegated with id-kp-OCSPSigning."""
    data, signature = response.tbs_response_bytes, response.signature
    algorithm = response.signature_hash_algorithm
    if _verify(issuer.public_key(), signature, data, algorithm):
        return True
    delegate = _delegated(response, issuer)
    return delegate is not None and _verify(delegate.public_key(), signature, data, algorithm)


def _fresh(this_update: datetime, next_update: datetime | None, now: datetime) -> bool:
    return this_update <= now + _SKEW and (next_update is None or next_update >= now - _SKEW)


def _ocsp_state(
    response: ocsp.OCSPResponse, leaf: x509.Certificate, issuer: x509.Certificate, now: datetime
) -> RevocationResult:
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return RevocationResult(
            RevocationState.FAILED, "OCSP", f"responder said {response.response_status.name}"
        )
    if response.serial_number != leaf.serial_number:
        return RevocationResult(
            RevocationState.UNVERIFIED, "OCSP", "answer is for another certificate"
        )
    if not ocsp_signed(response, issuer):
        return RevocationResult(RevocationState.UNVERIFIED, "OCSP", "signature does not verify")
    if not _fresh(response.this_update_utc, response.next_update_utc, now):
        return RevocationResult(RevocationState.UNVERIFIED, "OCSP", "answer is stale")
    return _status(response)


def _status(response: ocsp.OCSPResponse) -> RevocationResult:
    status = response.certificate_status
    if status == ocsp.OCSPCertStatus.REVOKED:
        when = response.revocation_time_utc
        reason = response.revocation_reason.name if response.revocation_reason else "unspecified"
        return RevocationResult(
            RevocationState.REVOKED, "OCSP", f"revoked {when:%Y-%m-%d} ({reason})"
        )
    if status == ocsp.OCSPCertStatus.UNKNOWN:
        return RevocationResult(RevocationState.UNKNOWN, "OCSP", "responder does not know it")
    return RevocationResult(RevocationState.GOOD, "OCSP", "not revoked, signed and fresh")


def check_ocsp(
    url: str, leaf: x509.Certificate, issuer: x509.Certificate, now: datetime
) -> RevocationResult:
    # RFC 5019 responders expect SHA-1 CertIDs; it identifies, it does not protect.
    cert_id_hash = hashes.SHA1()  # noqa: S303
    request = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, cert_id_hash).build()
    body = request.public_bytes(serialization.Encoding.DER)
    data = fetch_url(url, OCSP_MAX_BYTES, REVOCATION_TIMEOUT_SECONDS, body, _OCSP_TYPE)
    try:
        response = ocsp.load_der_ocsp_response(data)
    except ValueError as exc:
        raise InputError(f"{url} did not return an OCSP response") from exc
    return _ocsp_state(response, leaf, issuer, now)


def _load_crl(data: bytes) -> x509.CertificateRevocationList:
    try:
        return x509.load_der_x509_crl(data)
    except ValueError:
        return x509.load_pem_x509_crl(data)


def check_crl(
    url: str, leaf: x509.Certificate, issuer: x509.Certificate, now: datetime
) -> RevocationResult:
    data = fetch_url(url, CRL_MAX_BYTES, REVOCATION_TIMEOUT_SECONDS)
    try:
        crl = _load_crl(data)
        signed = crl.is_signature_valid(issuer.public_key())  # type: ignore[arg-type]
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise InputError(f"{url} did not return a usable CRL") from exc
    if not signed:
        return RevocationResult(RevocationState.UNVERIFIED, "CRL", "signature does not verify")
    if not _fresh(crl.last_update_utc, crl.next_update_utc, now):
        return RevocationResult(RevocationState.UNVERIFIED, "CRL", "the CRL is stale")
    entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
    if entry is not None:
        return RevocationResult(
            RevocationState.REVOKED, "CRL", f"revoked {entry.revocation_date_utc:%Y-%m-%d}"
        )
    return RevocationResult(RevocationState.GOOD, "CRL", "not listed, signed and current")


_CHECKS = (("OCSP", check_ocsp), ("CRL", check_crl))


def check_revocation(
    leaf: x509.Certificate,
    issuer: x509.Certificate,
    urls: tuple[tuple[str, ...], tuple[str, ...]],
    now: datetime,
) -> RevocationResult:
    """OCSP first, then CRLs; the first verified answer (good or revoked) wins."""
    problems: list[str] = []
    answered: RevocationResult | None = None
    for (method, check), candidates in zip(_CHECKS, urls, strict=True):
        for url in candidates:
            try:
                result = check(url, leaf, issuer, now)
            except InputError as exc:
                problems.append(str(exc))
                continue
            if result.state in (RevocationState.GOOD, RevocationState.REVOKED):
                return result
            problems.append(f"{method} {url}: {result.detail}")
            answered = answered or result
    if answered is not None:
        return RevocationResult(answered.state, answered.method, "; ".join(problems))
    if not problems:
        return RevocationResult(RevocationState.UNCHECKED, "-", "no OCSP or CRL address in it")
    return RevocationResult(RevocationState.FAILED, "OCSP/CRL", "; ".join(problems))

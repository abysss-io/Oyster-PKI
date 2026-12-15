from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

from oyster_pki.domain.constants import ANALYSE_MAX_FILE_BYTES, Severity
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.inspect import ExtensionInfo, extension_infos, inspect, key_text
from oyster_pki.domain.lint import Finding, leaf_purpose
from oyster_pki.features.analyse.report import AnalysisReport, Checks, analyse_certs
from oyster_pki.features.analyse.trust import Anchor, order_bundle

PublicKey = serialization.SSHCertPublicKeyTypes
_PEM_CERT = b"-----BEGIN CERTIFICATE-----"
_PEM_PKCS7 = b"-----BEGIN PKCS7-----"
_PEM_CSR = b"-----BEGIN CERTIFICATE REQUEST-----"
_PEM_KEY = b"PRIVATE KEY-----"
_RAW = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo


@dataclass(frozen=True)
class CsrInfo:
    subject: str
    key: str
    sans: tuple[str, ...]
    signature_ok: bool
    extensions: tuple[ExtensionInfo, ...]
    pem: str


@dataclass(frozen=True)
class Material:
    certs: list[x509.Certificate] = field(default_factory=list)
    key: PublicKey | None = None
    csr: x509.CertificateSigningRequest | None = None
    notes: list[str] = field(default_factory=list)


def _pem_parts(data: bytes, password: bytes | None) -> Material:
    certs = x509.load_pem_x509_certificates(data) if _PEM_CERT in data else []
    if _PEM_PKCS7 in data:
        certs += pkcs7.load_pem_pkcs7_certificates(data)
    csr = x509.load_pem_x509_csr(data) if _PEM_CSR in data else None
    key = _pem_key(data, password) if _PEM_KEY in data else None
    return Material(certs, key, csr)


def _pem_key(data: bytes, password: bytes | None) -> PublicKey | None:
    try:
        private = serialization.load_pem_private_key(data, password)
    except TypeError as exc:
        raise InputError("The private key is encrypted: enter its password") from exc
    except ValueError as exc:
        raise InputError(f"Cannot read the private key: {exc}") from exc
    return private.public_key()  # type: ignore[return-value]


def _der_parts(data: bytes, password: bytes | None) -> Material:
    loaders: tuple[Callable[[], Material], ...] = (
        lambda: Material([x509.load_der_x509_certificate(data)]),
        lambda: Material(pkcs7.load_der_pkcs7_certificates(data)),
        lambda: Material(csr=x509.load_der_x509_csr(data)),
        lambda: _pkcs12(data, password),
    )
    for loader in loaders:
        try:
            return loader()
        except (ValueError, TypeError):
            continue
    raise InputError("Not a certificate, chain, CSR, PKCS#12 or PEM file (or wrong password)")


def _pkcs12(data: bytes, password: bytes | None) -> Material:
    key, cert, extra = pkcs12.load_key_and_certificates(data, password)
    certs = ([cert] if cert else []) + list(extra)
    public = key.public_key() if key else None
    return Material(certs, public, None, ["PKCS#12 bundle"])  # type: ignore[arg-type]


def load_material(data: bytes, password: str = "") -> Material:
    if len(data) > ANALYSE_MAX_FILE_BYTES:
        raise InputError(f"Files larger than {ANALYSE_MAX_FILE_BYTES} bytes are not analysed")
    secret = password.encode() or None
    try:
        found = _pem_parts(data, secret) if b"-----BEGIN" in data else _der_parts(data, secret)
    except ValueError as exc:
        raise InputError(f"Cannot parse the input: {exc}") from exc
    if not found.certs and found.csr is None:
        raise InputError("No certificate or CSR found in the input")
    return found


def _same_key(a: PublicKey, b: PublicKey) -> bool:
    return a.public_bytes(*_RAW) == b.public_bytes(*_RAW)


def key_finding(material: Material) -> list[Finding]:
    key = material.key
    if key is None or not material.certs:
        return []
    owner = next((c for c in material.certs if _same_key(key, c.public_key())), None)  # type: ignore[arg-type]
    if owner is not None:
        message = f"The private key belongs to {inspect(owner).common_name}"
        return [Finding(Severity.OK, "key-match", message, inspect(owner).sha256)]
    message = "The private key does NOT belong to the certificate"
    return [Finding(Severity.ERROR, "key-mismatch", message)]


def csr_info(csr: x509.CertificateSigningRequest) -> CsrInfo:
    try:
        sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = tuple(str(n.value) for n in sans)
    except x509.ExtensionNotFound:
        names = ()
    pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    return CsrInfo(
        subject=csr.subject.rfc4514_string(),
        key=key_text(csr)[0],
        sans=names,
        signature_ok=csr.is_signature_valid,
        extensions=extension_infos(csr.extensions),
        pem=pem,
    )


def analyse_material(
    material: Material, anchors: list[Anchor], host: str | None, now: datetime, source: str
) -> AnalysisReport:
    if not material.certs:
        return AnalysisReport(source, host, [], [], [], notes=material.notes)
    certs = order_bundle(material.certs)
    checks = Checks(purpose=leaf_purpose(inspect(certs[0])), order=False)
    report = analyse_certs(certs, anchors, host, now, source, checks=checks)
    return replace(report, findings=report.findings + key_finding(material), notes=material.notes)

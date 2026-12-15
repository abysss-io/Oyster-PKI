from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID

from oyster_pki.domain.ext_text import describe
from oyster_pki.domain.sans import from_extension

SECONDS_PER_DAY = 86_400


@dataclass(frozen=True)
class ExtensionInfo:
    name: str
    oid: str
    critical: bool
    value: str


@dataclass(frozen=True)
class CertInfo:
    subject: str
    issuer: str
    common_name: str
    issuer_name: str
    serial: str
    not_before: datetime
    not_after: datetime
    key: str
    key_bits: int
    signature: str
    sans: tuple[str, ...]
    eku: tuple[str, ...]
    key_cert_sign: bool
    is_ca: bool
    path_length: int | None
    self_signed: bool
    sha256: str
    sha1: str
    ski: str
    aki: str
    ocsp: tuple[str, ...]
    ca_issuers: tuple[str, ...]
    crl: tuple[str, ...]
    scts: int
    extensions: tuple[ExtensionInfo, ...]
    pem: str

    def days_left(self, now: datetime) -> int:
        return int((self.not_after - now).total_seconds() // SECONDS_PER_DAY)

    @property
    def lifetime_days(self) -> int:
        return int((self.not_after - self.not_before).total_seconds() // SECONDS_PER_DAY)


def _ext(cert: x509.Certificate, kind: type[x509.ExtensionType]) -> x509.ExtensionType | None:
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def key_text(cert: x509.Certificate | x509.CertificateSigningRequest) -> tuple[str, int]:
    try:
        key = cert.public_key()
    except (ValueError, x509.UnsupportedGeneralNameType):
        return _algorithm(cert), 0
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}", key.key_size
    return _algorithm(cert), 0


def _algorithm(item: x509.Certificate | x509.CertificateSigningRequest) -> str:
    oid = getattr(item, "public_key_algorithm_oid", None)
    if oid is None:
        return "unknown key"
    return str(getattr(oid, "_name", oid.dotted_string))


def signature_text(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", "")
    return name if name and name != "Unknown OID" else oid.dotted_string


def _common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(values[0].value) if values else ""


def _access(cert: x509.Certificate, method: x509.ObjectIdentifier) -> tuple[str, ...]:
    aia = _ext(cert, x509.AuthorityInformationAccess)
    if not isinstance(aia, x509.AuthorityInformationAccess):
        return ()
    return tuple(str(d.access_location.value) for d in aia if d.access_method == method)


def _crl(cert: x509.Certificate) -> tuple[str, ...]:
    points = _ext(cert, x509.CRLDistributionPoints)
    if not isinstance(points, x509.CRLDistributionPoints):
        return ()
    return tuple(str(n.value) for p in points for n in p.full_name or [])


def _key_id(cert: x509.Certificate) -> tuple[str, str]:
    ski = _ext(cert, x509.SubjectKeyIdentifier)
    aki = _ext(cert, x509.AuthorityKeyIdentifier)
    ski_text = ski.digest.hex(":") if isinstance(ski, x509.SubjectKeyIdentifier) else ""
    aki_id = aki.key_identifier if isinstance(aki, x509.AuthorityKeyIdentifier) else None
    return ski_text, aki_id.hex(":") if aki_id else ""


def extension_infos(extensions: x509.Extensions) -> tuple[ExtensionInfo, ...]:
    found: list[ExtensionInfo] = []
    for ext in extensions:
        name = getattr(ext.oid, "_name", "") or ext.oid.dotted_string
        try:
            value = describe(ext)
        except (ValueError, AttributeError):
            value = "(could not decode)"
        found.append(ExtensionInfo(name, ext.oid.dotted_string, ext.critical, value))
    return tuple(found)


def _scts(cert: x509.Certificate) -> int:
    value = _ext(cert, x509.PrecertificateSignedCertificateTimestamps)
    return (
        len(list(value)) if isinstance(value, x509.PrecertificateSignedCertificateTimestamps) else 0
    )


def inspect(cert: x509.Certificate) -> CertInfo:
    basic = _ext(cert, x509.BasicConstraints)
    sans = _ext(cert, x509.SubjectAlternativeName)
    key, bits = key_text(cert)
    ski, aki = _key_id(cert)
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        common_name=_common_name(cert.subject) or cert.subject.rfc4514_string(),
        issuer_name=_common_name(cert.issuer) or cert.issuer.rfc4514_string(),
        serial=f"{cert.serial_number:x}",
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        key=key,
        key_bits=bits,
        signature=signature_text(cert),
        sans=_san_list(sans),
        eku=_eku(cert),
        key_cert_sign=_can_sign(cert),
        is_ca=isinstance(basic, x509.BasicConstraints) and basic.ca,
        path_length=basic.path_length if isinstance(basic, x509.BasicConstraints) else None,
        self_signed=cert.subject == cert.issuer and (not aki or aki == ski),
        sha256=cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        sha1=cert.fingerprint(hashes.SHA1()).hex(":").upper(),  # noqa: S303 - display only
        ski=ski,
        aki=aki,
        ocsp=_access(cert, AuthorityInformationAccessOID.OCSP),
        ca_issuers=_access(cert, AuthorityInformationAccessOID.CA_ISSUERS),
        crl=_crl(cert),
        scts=_scts(cert),
        extensions=extension_infos(cert.extensions),
        pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


def _eku(cert: x509.Certificate) -> tuple[str, ...]:
    usage = _ext(cert, x509.ExtendedKeyUsage)
    if not isinstance(usage, x509.ExtendedKeyUsage):
        return ()
    return tuple(getattr(oid, "_name", "") or oid.dotted_string for oid in usage)


def _can_sign(cert: x509.Certificate) -> bool:
    usage = _ext(cert, x509.KeyUsage)
    return isinstance(usage, x509.KeyUsage) and usage.key_cert_sign


def _san_list(sans: x509.ExtensionType | None) -> tuple[str, ...]:
    if not isinstance(sans, x509.SubjectAlternativeName):
        return ()
    parsed = from_extension(sans)
    return (*parsed.dns, *(str(ip) for ip in parsed.ips), *parsed.emails, *parsed.uris)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)

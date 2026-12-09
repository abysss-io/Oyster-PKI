from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509

from oyster_pki.domain.constants import CLOCK_SKEW, SERIAL_BITS
from oyster_pki.domain.extensions import build_extensions
from oyster_pki.domain.keys import PrivateKey, PublicKey, key_algo_of, signing_hash
from oyster_pki.domain.models import CertSpec
from oyster_pki.domain.policy import cap_warning, security_warnings


@dataclass(frozen=True)
class Issuer:
    certificate: x509.Certificate | None
    key: PrivateKey

    @property
    def name(self) -> x509.Name | None:
        return self.certificate.subject if self.certificate else None

    @property
    def ski(self) -> x509.SubjectKeyIdentifier | None:
        if self.certificate is None:
            return None
        ext = self.certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        return ext.value


@dataclass(frozen=True)
class BuildResult:
    certificate: x509.Certificate
    warnings: list[str]


def new_serial() -> int:
    return secrets.randbits(SERIAL_BITS) | 1 << (SERIAL_BITS - 1)


def validity_window(
    days: int, issuer: x509.Certificate | None, now: datetime | None = None
) -> tuple[datetime, datetime, str | None]:
    start = (now or datetime.now(timezone.utc)) - CLOCK_SKEW
    end = start + CLOCK_SKEW + timedelta(days=days)
    if issuer is None:
        return start, end, None
    issuer_end = issuer.not_valid_after_utc
    warning = cap_warning(end, issuer_end)
    return max(start, issuer.not_valid_before_utc), min(end, issuer_end), warning


def build_certificate(spec: CertSpec, subject_key: PublicKey, issuer: Issuer) -> BuildResult:
    start, end, cap = validity_window(spec.days, issuer.certificate)
    subject = spec.subject.to_name()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.name or subject)
        .public_key(subject_key)
        .serial_number(new_serial())
        .not_valid_before(start)
        .not_valid_after(end)
    )
    for ext in build_extensions(spec, subject_key, issuer.ski):
        builder = builder.add_extension(ext.value, critical=ext.critical)
    signer_algo = key_algo_of(issuer.key.public_key())
    cert = builder.sign(issuer.key, signing_hash(signer_algo, spec.hash_algo))
    warnings = security_warnings(spec) + ([cap] if cap else [])
    return BuildResult(cert, warnings)

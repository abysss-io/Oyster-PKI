from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID

from oyster_pki.domain.constants import CertRole, CertStatus
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.workspace import Workspace

_LEAF_EKU = {
    CertRole.SERVER: ExtendedKeyUsageOID.SERVER_AUTH,
    CertRole.CLIENT: ExtendedKeyUsageOID.CLIENT_AUTH,
}


@dataclass
class VerifyReport:
    slug: str
    chain: list[str]
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify(ws: Workspace, slug: str, at: datetime | None = None) -> VerifyReport:
    records = ws.chain_records(slug)
    certs = ws.chain(slug)
    report = VerifyReport(slug, [r.slug for r in records])
    moment = at or datetime.now(timezone.utc)
    for index, (record, cert) in enumerate(zip(records, certs, strict=True)):
        report.problems += _check_one(record, cert, moment)
        issuer = certs[index + 1] if index + 1 < len(certs) else cert
        report.problems += _check_link(record.slug, cert, issuer, index)
    report.problems += _check_eku(records[0], certs[0])
    return report


def _check_one(record: CertRecord, cert: x509.Certificate, moment: datetime) -> list[str]:
    problems: list[str] = []
    if record.status == CertStatus.REVOKED:
        problems.append(f"{record.slug}: revoked")
    if not cert.not_valid_before_utc <= moment <= cert.not_valid_after_utc:
        problems.append(f"{record.slug}: not valid at {moment:%Y-%m-%d %H:%M} UTC")
    return problems


def _check_link(
    slug: str, cert: x509.Certificate, issuer: x509.Certificate, depth_below: int
) -> list[str]:
    try:
        cert.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature) as exc:
        return [f"{slug}: signature/issuer check failed ({exc or type(exc).__name__})"]
    if issuer is cert:
        return []
    constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
    if not constraints.ca:
        return [f"{slug}: issuer is not a CA"]
    if constraints.path_length is not None and depth_below > constraints.path_length:
        return [f"{slug}: issuer path length {constraints.path_length} exceeded"]
    return []


def _check_eku(record: CertRecord, cert: x509.Certificate) -> list[str]:
    wanted = _LEAF_EKU.get(record.role)
    if wanted is None:
        return []
    try:
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return [f"{record.slug}: missing extended key usage"]
    return [] if wanted in usages else [f"{record.slug}: EKU lacks {wanted._name}"]

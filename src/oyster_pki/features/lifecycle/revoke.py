from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from oyster_pki.domain.constants import (
    DEFAULT_CRL_DAYS,
    CertRole,
    CertStatus,
    HashAlgo,
    RevocationReason,
)
from oyster_pki.domain.errors import PolicyError
from oyster_pki.domain.keys import key_algo_of, signing_hash
from oyster_pki.features.inventory.db import CertRecord, Revocation, now_iso
from oyster_pki.features.inventory.store import write_public
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import PassphraseProvider, unlock_ca

_REASON_FLAGS = {
    RevocationReason.KEY_COMPROMISE: x509.ReasonFlags.key_compromise,
    RevocationReason.CA_COMPROMISE: x509.ReasonFlags.ca_compromise,
    RevocationReason.AFFILIATION_CHANGED: x509.ReasonFlags.affiliation_changed,
    RevocationReason.SUPERSEDED: x509.ReasonFlags.superseded,
    RevocationReason.CESSATION_OF_OPERATION: x509.ReasonFlags.cessation_of_operation,
}


def revoke(
    ws: Workspace,
    slug: str,
    reason: RevocationReason,
    provider: PassphraseProvider,
    publish_crl: bool = True,
) -> tuple[CertRecord, Path | None]:
    record = ws.record(slug)
    if record.role == CertRole.ROOT or record.parent_slug is None:
        raise PolicyError("A root CA cannot be revoked; remove it from trust stores instead")
    if record.status == CertStatus.REVOKED:
        raise PolicyError(f"{slug!r} is already revoked")
    crl_issuer = unlock_ca(ws, record.parent_slug, provider) if publish_crl else None
    ws.db.add_revocation(
        Revocation(record.serial, slug, record.parent_slug, now_iso(), reason.value)
    )
    ws.db.set_status(slug, CertStatus.REVOKED)
    ws.db.audit("revoke", slug, reason.value)
    if crl_issuer is None:
        return ws.record(slug), None
    return ws.record(slug), generate_crl(ws, record.parent_slug, provider)


def generate_crl(
    ws: Workspace, ca_slug: str, provider: PassphraseProvider, days: int = DEFAULT_CRL_DAYS
) -> Path:
    ca = unlock_ca(ws, ca_slug, provider)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.certificate.subject)
        .last_update(now)
        .next_update(now + timedelta(days=days))
        .add_extension(x509.CRLNumber(ws.db.next_crl_number(ca_slug)), critical=False)
        .add_extension(_aki(ca.certificate), critical=False)
    )
    for rev in ws.db.revocations_for(ca_slug):
        builder = builder.add_revoked_certificate(_revoked(rev))
    algo = key_algo_of(ca.key.public_key())
    crl = builder.sign(ca.key, signing_hash(algo, HashAlgo.SHA256))
    path = write_public(ws.store.crl_path(ca_slug), crl.public_bytes(serialization.Encoding.PEM))
    ws.db.audit("crl", ca_slug, str(path))
    return path


def _aki(cert: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)


def _revoked(rev: Revocation) -> x509.RevokedCertificate:
    builder = (
        x509.RevokedCertificateBuilder()
        .serial_number(int(rev.serial, 16))
        .revocation_date(datetime.fromisoformat(rev.revoked_at))
    )
    flag = _REASON_FLAGS.get(RevocationReason(rev.reason))
    if flag is not None:
        builder = builder.add_extension(x509.CRLReason(flag), critical=False)
    return builder.build()

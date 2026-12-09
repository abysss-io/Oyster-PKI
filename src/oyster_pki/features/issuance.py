from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from oyster_pki.domain.builder import Issuer, build_certificate
from oyster_pki.domain.constants import CA_ROLES, CertRole, CertStatus, KeyProtection
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    KeyUnavailableError,
    PolicyError,
    WrongPassphraseError,
)
from oyster_pki.domain.hierarchy import check_parent, constraint_sets
from oyster_pki.domain.keys import (
    PrivateKey,
    PublicKey,
    key_algo_of,
    load_private_key,
    private_key_pem,
)
from oyster_pki.domain.models import CertSpec
from oyster_pki.domain.policy import constraint_violations
from oyster_pki.features.inventory.db import CertRecord, now_iso
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.vault.ca_keys import vaulted_key_pem


class PassphraseProvider(Protocol):
    def passphrase(self, slug: str, label: str, check: Callable[[bytes], bool]) -> bytes: ...


@dataclass(frozen=True)
class UnlockedCA:
    record: CertRecord
    certificate: x509.Certificate
    key: PrivateKey
    passphrase: bytes | None

    @property
    def issuer(self) -> Issuer:
        return Issuer(self.certificate, self.key)


@dataclass(frozen=True)
class IssueRequest:
    slug: str
    spec: CertSpec
    parent_slug: str | None
    protection: KeyProtection
    key: PrivateKey | None = None
    public_key: PublicKey | None = None
    own_passphrase: bytes | None = None


@dataclass(frozen=True)
class IssueOutcome:
    record: CertRecord
    certificate: x509.Certificate
    warnings: list[str]


def key_owner(record: CertRecord) -> str:
    if record.key_protection == KeyProtection.ISSUER and record.parent_slug:
        return record.parent_slug
    return record.slug


def unlock_key(
    ws: Workspace, record: CertRecord, provider: PassphraseProvider
) -> tuple[PrivateKey, bytes | None]:
    if record.key_protection in (KeyProtection.OFFLINE, KeyProtection.EXTERNAL):
        raise KeyUnavailableError(
            f"Private key of {record.slug!r} is {record.key_protection.value}"
        )
    pem = _stored_key_pem(ws, record, provider)
    if record.key_protection == KeyProtection.NONE:
        return load_private_key(pem, None), None
    owner = key_owner(record)
    passphrase = provider.passphrase(owner, f"passphrase for {owner}", _checker(pem))
    return load_private_key(pem, passphrase), passphrase


def _stored_key_pem(ws: Workspace, record: CertRecord, provider: PassphraseProvider) -> bytes:
    if record.key_protection == KeyProtection.VAULT:
        return vaulted_key_pem(ws, record.slug, provider)
    return ws.store.load_key_pem(record.role, record.slug)


def _checker(pem: bytes) -> Callable[[bytes], bool]:
    def check(candidate: bytes) -> bool:
        try:
            load_private_key(pem, candidate)
        except WrongPassphraseError:
            return False
        return True

    return check


def unlock_ca(ws: Workspace, slug: str, provider: PassphraseProvider) -> UnlockedCA:
    record = ws.record(slug)
    if record.role not in CA_ROLES:
        raise PolicyError(f"{slug!r} is not a CA")
    if record.status != CertStatus.ACTIVE:
        raise PolicyError(f"CA {slug!r} is {record.status.value}")
    if record.expires <= datetime.now(timezone.utc):
        raise PolicyError(f"CA {slug!r} expired on {record.not_after[:10]}; renew it first")
    key, passphrase = unlock_key(ws, record, provider)
    return UnlockedCA(record, ws.cert(slug), key, passphrase)


def issue(ws: Workspace, req: IssueRequest, parent: UnlockedCA | None) -> IssueOutcome:
    if ws.db.find(req.slug) is not None:
        raise AlreadyExistsError(f"{req.slug!r} already exists; use renew or choose another name")
    public_key = req.public_key or (req.key.public_key() if req.key else None)
    if public_key is None:
        raise PolicyError("A key or public key is required")
    issuer = parent.issuer if parent else Issuer(None, _require(req.key))
    if parent is not None:
        _check_issuer(ws, parent, req.spec)
    result = build_certificate(req.spec, public_key, issuer)
    key_pem = _key_pem(req, parent)
    record = make_record(
        req.slug, req.parent_slug, req.spec.role, result.certificate, req.protection
    )
    ws.store.save(req.spec.role, req.slug, result.certificate, key_pem, meta_for(record))
    ws.db.insert(record)
    ws.db.audit("issue", req.slug, f"{req.spec.role.value} serial={record.serial}")
    return IssueOutcome(record, result.certificate, result.warnings)


def _require(key: PrivateKey | None) -> PrivateKey:
    if key is None:
        raise PolicyError("Self-signed certificates need a private key")
    return key


def _check_issuer(ws: Workspace, parent: UnlockedCA, spec: CertSpec) -> None:
    check_parent(parent.record.role, parent.certificate, spec.role, spec.path_len)
    for permitted in constraint_sets(ws.chain(parent.record.slug)):
        problems = constraint_violations(spec.sans, permitted)
        if problems:
            raise PolicyError("; ".join(problems))


def _key_pem(req: IssueRequest, parent: UnlockedCA | None) -> bytes | None:
    if req.key is None:
        return None
    passphrase = {
        KeyProtection.OWN: req.own_passphrase,
        KeyProtection.ISSUER: parent.passphrase if parent else None,
        KeyProtection.NONE: None,
    }.get(req.protection)
    if req.protection != KeyProtection.NONE and not passphrase:
        raise PolicyError("Refusing to store an unencrypted key without --no-encrypt-key")
    return private_key_pem(req.key, passphrase)


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def make_record(
    slug: str,
    parent_slug: str | None,
    role: CertRole,
    cert: x509.Certificate,
    protection: KeyProtection,
) -> CertRecord:
    cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return CertRecord(
        slug=slug,
        parent_slug=parent_slug,
        role=role,
        common_name=str(cn[0].value) if cn else slug,
        serial=format(cert.serial_number, "x"),
        key_algo=key_algo_of(cert.public_key()).value,
        not_before=cert.not_valid_before_utc.isoformat(timespec="seconds"),
        not_after=cert.not_valid_after_utc.isoformat(timespec="seconds"),
        status=CertStatus.ACTIVE,
        fingerprint=fingerprint(cert),
        key_protection=protection,
        created_at=now_iso(),
    )


def meta_for(record: CertRecord) -> dict[str, object]:
    return {
        "slug": record.slug,
        "parent": record.parent_slug,
        "role": record.role.value,
        "key_protection": record.key_protection.value,
        "created_at": record.created_at,
    }

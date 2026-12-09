from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from oyster_pki.domain.builder import Issuer
from oyster_pki.domain.constants import CertStatus, KeyAlgo, KeyProtection
from oyster_pki.domain.errors import PolicyError
from oyster_pki.domain.keys import PrivateKey, PublicKey, generate_key, private_key_pem
from oyster_pki.domain.renewal import renew_certificate
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import (
    IssueOutcome,
    PassphraseProvider,
    make_record,
    meta_for,
    unlock_ca,
    unlock_key,
)
from oyster_pki.features.vault.ca_keys import replace_vaulted_key


@dataclass
class _NewKey:
    public: PublicKey
    key: PrivateKey | None = None
    pem: bytes | None = None
    notes: list[str] = field(default_factory=list)


def renew(
    ws: Workspace,
    slug: str,
    provider: PassphraseProvider,
    rekey: bool = False,
    days: int | None = None,
) -> IssueOutcome:
    record = ws.record(slug)
    if record.status != CertStatus.ACTIVE:
        raise PolicyError(f"{slug!r} is {record.status.value}; issue a new certificate instead")
    old = ws.cert(slug)
    new_key = _rekey(ws, record, provider) if rekey else _NewKey(old.public_key())
    issuer = _issuer(ws, record, provider, new_key)
    cert, cap = renew_certificate(old, new_key.public, issuer, days)
    new_record = make_record(slug, record.parent_slug, record.role, cert, record.key_protection)
    ws.store.archive(record.role, slug, record.serial)
    ws.store.save(
        record.role, slug, cert, _key_to_save(ws, record, new_key, provider), meta_for(new_record)
    )
    ws.db.replace(new_record, record)
    ws.db.audit("renew", slug, f"serial {record.serial} -> {new_record.serial} rekey={rekey}")
    return IssueOutcome(new_record, cert, new_key.notes + ([cap] if cap else []))


def _key_to_save(
    ws: Workspace, record: CertRecord, new_key: _NewKey, provider: PassphraseProvider
) -> bytes | None:
    if new_key.pem is None or record.key_protection != KeyProtection.VAULT:
        return new_key.pem
    replace_vaulted_key(ws, record, new_key.pem, provider)
    return None


def _issuer(
    ws: Workspace, record: CertRecord, provider: PassphraseProvider, new_key: _NewKey
) -> Issuer:
    if record.parent_slug is not None:
        return unlock_ca(ws, record.parent_slug, provider).issuer
    if new_key.key is not None:
        return Issuer(None, new_key.key)
    key, _ = unlock_key(ws, record, provider)
    return Issuer(None, key)


def _rekey(ws: Workspace, record: CertRecord, provider: PassphraseProvider) -> _NewKey:
    if record.key_protection in (KeyProtection.EXTERNAL, KeyProtection.OFFLINE):
        raise PolicyError(f"Cannot rekey {record.slug!r}: its key is {record.key_protection.value}")
    _, passphrase = unlock_key(ws, record, provider)
    key = generate_key(KeyAlgo(record.key_algo))
    notes = []
    if ws.db.children(record.slug):
        notes.append("CA was rekeyed: certificates it issued must be renewed to chain to it.")
    return _NewKey(key.public_key(), key, private_key_pem(key, passphrase), notes)


def expiring(ws: Workspace, window_days: int) -> list[CertRecord]:
    cutoff = datetime.now(timezone.utc) + timedelta(days=window_days)
    return ws.db.expiring_before(cutoff)


def renew_expiring(
    ws: Workspace, window_days: int, provider: PassphraseProvider, rekey: bool = False
) -> list[IssueOutcome]:
    due = sorted(expiring(ws, window_days), key=lambda r: len(ws.chain_records(r.slug)))
    return [renew(ws, r.slug, provider, rekey) for r in due]

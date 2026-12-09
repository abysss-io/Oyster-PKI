from __future__ import annotations

from oyster_pki.domain.constants import VAULT_SLOT, CertStatus, KeyProtection
from oyster_pki.domain.errors import UnsupportedError, WrongPassphraseError
from oyster_pki.domain.keys import load_private_key
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.session.keyring import KernelKeyring
from oyster_pki.features.vault.ca_keys import ca_key_entry
from oyster_pki.features.vault.container import Vault

_UNLOCKABLE = (KeyProtection.OWN, KeyProtection.VAULT)


def unlock(
    ws: Workspace,
    keyring: KernelKeyring,
    passphrase: bytes,
    ttl_seconds: int,
    only: str | None = None,
    vault: Vault | None = None,
) -> list[str]:
    if not keyring.available:
        raise UnsupportedError("Kernel keyring unavailable; use OYSTER_ISSUER_PASSPHRASE instead")
    unlocked = [
        r.slug
        for r in _candidates(ws, only)
        if _opens(ws, r, passphrase, vault) and keyring.store(r.slug, passphrase, ttl_seconds)
    ]
    if unlocked:
        ws.db.audit("unlock", None, f"{','.join(unlocked)} ttl={ttl_seconds}s")
    return unlocked


def _candidates(ws: Workspace, only: str | None) -> list[CertRecord]:
    return [
        r
        for r in ws.cas()
        if (not only or r.slug == only)
        and r.status == CertStatus.ACTIVE
        and r.key_protection in _UNLOCKABLE
    ]


def _opens(ws: Workspace, record: CertRecord, passphrase: bytes, vault: Vault | None) -> bool:
    if record.key_protection == KeyProtection.VAULT:
        if vault is None:
            return False
        pem = vault.get(ca_key_entry(record.slug))
    else:
        pem = ws.store.load_key_pem(record.role, record.slug)
    try:
        load_private_key(pem, passphrase)
    except WrongPassphraseError:
        return False
    return True


def lock(ws: Workspace, keyring: KernelKeyring) -> list[str]:
    slots = [r.slug for r in ws.cas()] + [VAULT_SLOT]
    locked = [slot for slot in slots if keyring.remove(slot)]
    ws.db.audit("lock", None, ",".join(locked))
    return locked

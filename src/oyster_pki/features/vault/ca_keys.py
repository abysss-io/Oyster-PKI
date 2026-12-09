from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from oyster_pki.domain.constants import (
    CA_KEY_ARCHIVE_SEPARATOR,
    CA_KEY_ENTRY_PREFIX,
    CA_ROLES,
    CertRole,
    CertStatus,
    KeyProtection,
    VaultEntryKind,
)
from oyster_pki.domain.errors import KeyUnavailableError, PolicyError, VaultIntegrityError
from oyster_pki.domain.util import check_slug
from oyster_pki.domain.vault import VaultEntry
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.store import shred, write_secret
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.vault.container import Vault, vault_path

if TYPE_CHECKING:
    from oyster_pki.features.issuance import PassphraseProvider


def ca_key_entry(slug: str) -> str:
    return f"{CA_KEY_ENTRY_PREFIX}{check_slug(slug)}"


def has_vault(ws: Workspace) -> bool:
    return Vault.exists(vault_path(ws.root))


def open_vault(ws: Workspace, provider: PassphraseProvider) -> Vault:
    return Vault.open(vault_path(ws.root), provider)


def seal_ca(ws: Workspace, vault: Vault, slug: str) -> VaultEntry:
    """Move a CA key (still PKCS#8-encrypted) into the vault and wipe the file."""
    record = ws.record(slug)
    if record.role not in CA_ROLES:
        raise PolicyError(f"{slug!r} is not a CA")
    if record.key_protection != KeyProtection.OWN:
        raise KeyUnavailableError(
            f"Key of {slug!r} is not held in the store ({record.key_protection.value})"
        )
    source = ws.store.key_path(record.role, slug)
    pem = ws.store.load_key_pem(record.role, slug)
    entry = vault.put(ca_key_entry(slug), pem, VaultEntryKind.CA_KEY, origin=str(source))
    if vault.get(ca_key_entry(slug)) != pem:
        raise VaultIntegrityError("Vault read-back failed; key left in the store")
    ws.db.set_key_protection(slug, KeyProtection.VAULT)
    shred(source)
    ws.db.audit("vault-seal", slug, ca_key_entry(slug))
    return entry


def unseal_ca(ws: Workspace, vault: Vault, slug: str) -> Path:
    record = ws.record(slug)
    if record.key_protection != KeyProtection.VAULT:
        raise PolicyError(f"Key of {slug!r} is not sealed in the vault")
    path = write_secret(ws.store.key_path(record.role, slug), vault.get(ca_key_entry(slug)))
    ws.db.set_key_protection(slug, KeyProtection.OWN)
    vault.remove(ca_key_entry(slug))
    ws.db.audit("vault-unseal", slug, str(path))
    return path


def sealable_roots(ws: Workspace) -> list[CertRecord]:
    return [
        r
        for r in ws.db.by_role(CertRole.ROOT)
        if r.key_protection == KeyProtection.OWN and r.status == CertStatus.ACTIVE
    ]


def seal_roots(ws: Workspace, vault: Vault, slugs: list[str] | None = None) -> list[str]:
    targets = [r.slug for r in sealable_roots(ws) if slugs is None or r.slug in slugs]
    for slug in targets:
        seal_ca(ws, vault, slug)
    return targets


def create_workspace_vault(
    ws: Workspace, passphrase: bytes, seal: bool = True
) -> tuple[Vault, list[str]]:
    vault = Vault.create(vault_path(ws.root), passphrase)
    ws.db.audit("vault-init", None, str(vault.path))
    return vault, seal_roots(ws, vault) if seal else []


def vaulted_key_pem(ws: Workspace, slug: str, provider: PassphraseProvider) -> bytes:
    return open_vault(ws, provider).get(ca_key_entry(slug))


def replace_vaulted_key(
    ws: Workspace, record: CertRecord, pem: bytes, provider: PassphraseProvider
) -> None:
    vault = open_vault(ws, provider)
    name = ca_key_entry(record.slug)
    vault.rename(name, f"{name}{CA_KEY_ARCHIVE_SEPARATOR}{record.serial}")
    vault.put(name, pem, VaultEntryKind.CA_KEY)

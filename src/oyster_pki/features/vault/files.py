from __future__ import annotations

from pathlib import Path

from oyster_pki.domain.constants import (
    CA_KEY_ARCHIVE_SEPARATOR,
    CA_KEY_ENTRY_PREFIX,
    VAULT_MAX_ENTRY_BYTES,
    VaultEntryKind,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    InputError,
    PolicyError,
    VaultIntegrityError,
)
from oyster_pki.domain.vault import VaultEntry
from oyster_pki.features.inventory.store import shred, write_secret
from oyster_pki.features.vault.container import Vault


def put_file(
    vault: Vault, source: Path, name: str | None = None, wipe_source: bool = False
) -> tuple[str, VaultEntry]:
    if source.is_symlink() or not source.is_file():
        raise InputError(f"{source} is not a regular file")
    if source.stat().st_size > VAULT_MAX_ENTRY_BYTES:
        raise InputError(f"{source} is larger than {VAULT_MAX_ENTRY_BYTES} bytes")
    data = source.read_bytes()
    entry_name = name or source.name
    entry = vault.put(entry_name, data, VaultEntryKind.FILE, origin=str(source.resolve()))
    if wipe_source:
        if vault.get(entry_name) != data:
            raise VaultIntegrityError("Vault read-back failed; source file kept")
        shred(source)
    return entry_name, entry


def put_secret(vault: Vault, name: str, secret: str) -> VaultEntry:
    if not secret:
        raise InputError("The secret is empty")
    return vault.put(name, secret.encode(), VaultEntryKind.SECRET)


def remove_entry(vault: Vault, name: str) -> VaultEntry:
    if name.startswith(CA_KEY_ENTRY_PREFIX) and CA_KEY_ARCHIVE_SEPARATOR not in name:
        raise PolicyError(f"{name!r} is a sealed CA key; use oyster vault unseal instead")
    return vault.remove(name)


def extract(vault: Vault, name: str, destination: Path, overwrite: bool = False) -> Path:
    target = destination / Path(name).name if destination.is_dir() else destination
    if target.exists() and not overwrite:
        raise AlreadyExistsError(f"{target} already exists (use --force to overwrite)")
    return write_secret(target, vault.get(name))

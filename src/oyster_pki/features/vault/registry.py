from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from oyster_pki.domain.constants import (
    CA_KEY_ARCHIVE_SEPARATOR,
    CA_KEY_ENTRY_PREFIX,
    DEFAULT_VAULT,
    VAULT_DIR,
    VAULTS_DIR,
)
from oyster_pki.domain.errors import NotFoundError, PolicyError
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.domain.vault_names import check_vault_name
from oyster_pki.domain.vault_protect import policy_of
from oyster_pki.features.inventory.store import ensure_dir, shred
from oyster_pki.features.vault.container import Vault

if TYPE_CHECKING:
    from oyster_pki.features.issuance import PassphraseProvider


@dataclass(frozen=True)
class VaultInfo:
    name: str
    path: Path
    created_at: str
    policy: UnlockPolicy


def vault_dir(root: Path, name: str = DEFAULT_VAULT) -> Path:
    if name == DEFAULT_VAULT:
        return root / VAULT_DIR
    return root / VAULTS_DIR / check_vault_name(name)


def vault_names(root: Path) -> list[str]:
    names = [DEFAULT_VAULT] if Vault.exists(vault_dir(root)) else []
    folder = root / VAULTS_DIR
    if folder.is_dir():
        names += sorted(p.name for p in folder.iterdir() if _named_vault(p))
    return names


def _named_vault(path: Path) -> bool:
    return path.name != DEFAULT_VAULT and path.is_dir() and Vault.exists(path)


def vault_exists(root: Path, name: str = DEFAULT_VAULT) -> bool:
    return Vault.exists(vault_dir(root, name))


def vault_info(root: Path, name: str) -> VaultInfo:
    path = vault_dir(root, name)
    header = Vault.read_header(path)
    return VaultInfo(name, path, header.created_at, policy_of(header))


def create_vault(root: Path, name: str, passphrase: bytes) -> Vault:
    path = vault_dir(root, check_vault_name(name))
    if name != DEFAULT_VAULT:
        ensure_dir(path.parent)
    return Vault.create(path, passphrase, name)


def open_vault_named(root: Path, name: str, provider: PassphraseProvider) -> Vault:
    path = vault_dir(root, name)
    if not Vault.exists(path):
        raise NotFoundError(f"No vault named {name!r}. Create one with: oyster vaults create")
    return Vault.open(path, provider, name)


def live_ca_keys(vault: Vault) -> list[str]:
    return [
        name
        for name in vault.entries()
        if name.startswith(CA_KEY_ENTRY_PREFIX) and CA_KEY_ARCHIVE_SEPARATOR not in name
    ]


def destroy_vault(vault: Vault) -> None:
    """Shred every object of an unlocked vault and remove its folder."""
    held = live_ca_keys(vault)
    if held:
        raise PolicyError(f"Vault {vault.name!r} still holds CA keys: unseal {', '.join(held)}")
    for path in sorted(p for p in vault.path.rglob("*") if p.is_file()):
        shred(path)
    shutil.rmtree(vault.path)

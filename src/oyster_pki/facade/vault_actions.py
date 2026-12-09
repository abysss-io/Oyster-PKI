from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from oyster_pki.domain.constants import VAULT_SLOT, KeyProtection, VaultEntryKind
from oyster_pki.domain.errors import InputError, VaultIntegrityError
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.domain.util import check_new_passphrase
from oyster_pki.domain.vault import KdfParams, SplitPolicy, VaultEntry
from oyster_pki.domain.vault_protect import policy_of
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.session.provider import SessionPassphrases
from oyster_pki.features.vault import files
from oyster_pki.features.vault.ca_keys import (
    create_workspace_vault,
    has_vault,
    open_vault,
    seal_ca,
    seal_roots,
    unseal_ca,
)
from oyster_pki.features.vault.container import Vault, vault_path


@dataclass(frozen=True)
class VaultView:
    entries: dict[str, VaultEntry]
    sealed: list[str]


@dataclass(frozen=True)
class VaultStatus:
    path: Path
    created_at: str
    kdf: KdfParams
    sealed: list[str]
    policy: UnlockPolicy


class VaultActions:
    """Vault use cases of the controller."""

    passphrases: SessionPassphrases

    @property
    def workspace(self) -> Workspace:
        raise NotImplementedError

    def has_vault(self) -> bool:
        return has_vault(self.workspace)

    def create_vault(self, passphrase: str) -> list[str]:
        secret = check_new_passphrase(passphrase)
        _, sealed = create_workspace_vault(self.workspace, secret)
        self.passphrases.remember(VAULT_SLOT, secret)
        return sealed

    def vault_view(self) -> VaultView:
        entries = open_vault(self.workspace, self.passphrases).entries()
        return VaultView(entries, self.sealed_slugs())

    def vault_check(self) -> list[str]:
        return open_vault(self.workspace, self.passphrases).check()

    def seal_all_roots(self) -> list[str]:
        return seal_roots(self.workspace, open_vault(self.workspace, self.passphrases))

    def seal_new_roots(self, slugs: list[str]) -> list[str]:
        if not slugs or not self.has_vault():
            return []
        return seal_roots(self.workspace, open_vault(self.workspace, self.passphrases), slugs)

    def toggle_seal(self, slug: str) -> str:
        ws = self.workspace
        vault = open_vault(ws, self.passphrases)
        if ws.record(slug).key_protection == KeyProtection.VAULT:
            unseal_ca(ws, vault, slug)
            return f"Key of {slug} restored to the store"
        seal_ca(ws, vault, slug)
        return f"Key of {slug} sealed in the vault"

    def sealed_slugs(self) -> list[str]:
        return [r.slug for r in self.workspace.cas() if r.key_protection == KeyProtection.VAULT]

    def vault_status(self) -> VaultStatus | None:
        path = vault_path(self.workspace.root)
        if not Vault.exists(path):
            return None
        header = Vault.read_header(path)
        kdf = header.kdf or _first_custodian_kdf(header.split)
        return VaultStatus(path, header.created_at, kdf, self.sealed_slugs(), policy_of(header))

    def vault_put_file(self, source: Path, name: str | None, wipe_source: bool) -> str:
        vault = open_vault(self.workspace, self.passphrases)
        return files.put_file(vault, source, name or None, wipe_source)[0]

    def vault_put_secret(self, name: str, secret: str) -> VaultEntry:
        return files.put_secret(open_vault(self.workspace, self.passphrases), name, secret)

    def vault_extract(self, name: str, destination: Path, overwrite: bool) -> Path:
        vault = open_vault(self.workspace, self.passphrases)
        return files.extract(vault, name, destination, overwrite)

    def vault_secret_text(self, name: str) -> str:
        vault = open_vault(self.workspace, self.passphrases)
        if vault.entries()[name].kind != VaultEntryKind.SECRET:
            raise InputError(f"{name} is not a text secret; extract it to a file instead")
        return vault.get(name).decode()

    def vault_remove(self, name: str) -> VaultEntry:
        return files.remove_entry(open_vault(self.workspace, self.passphrases), name)


def _first_custodian_kdf(split: SplitPolicy | None) -> KdfParams:
    if split is None:
        raise VaultIntegrityError("Vault header has no key derivation")
    return split.custodians[0].kdf

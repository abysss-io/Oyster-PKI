from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from oyster_pki.domain.constants import DEFAULT_VAULT, KeyProtection, VaultEntryKind
from oyster_pki.domain.errors import InputError, VaultIntegrityError
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.domain.util import check_new_passphrase
from oyster_pki.domain.vault import KdfParams, SplitPolicy, VaultEntry
from oyster_pki.domain.vault_backup import BACKUP_AUDIT_ACTION, RESTORE_AUDIT_ACTION
from oyster_pki.domain.vault_names import check_vault_name, vault_slot
from oyster_pki.domain.vault_protect import policy_of
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.session.provider import SessionPassphrases
from oyster_pki.features.vault import files
from oyster_pki.features.vault.backup import BackupInfo, backup_vault, restore_vault
from oyster_pki.features.vault.ca_keys import (
    create_workspace_vault,
    has_vault,
    key_vault,
    open_key_vault,
    open_vault,
    seal_ca,
    seal_roots,
    unseal_ca,
)
from oyster_pki.features.vault.container import Vault
from oyster_pki.features.vault.registry import (
    create_vault,
    destroy_vault,
    vault_dir,
    vault_names,
)


@dataclass(frozen=True)
class VaultView:
    entries: dict[str, VaultEntry]
    sealed: list[str]


@dataclass(frozen=True)
class VaultStatus:
    name: str
    path: Path
    created_at: str
    kdf: KdfParams
    sealed: list[str]
    policy: UnlockPolicy


class VaultActions:
    """Vault use cases of the controller."""

    passphrases: SessionPassphrases
    vault_name: str = DEFAULT_VAULT
    open_vaults: dict[str, Vault]

    @property
    def workspace(self) -> Workspace:
        raise NotImplementedError

    def _vault(self) -> Vault:
        cached = self.open_vaults.get(self.vault_name)
        if cached is not None and self._still_open(cached):
            return cached
        vault = open_vault(self.workspace, self.passphrases, self.vault_name)
        self.open_vaults[self.vault_name] = vault
        return vault

    def _still_open(self, vault: Vault) -> bool:
        # Lock forgets the session secret; a header rewritten elsewhere means re-unlock.
        if not self.passphrases.holds(vault.slot) or not Vault.exists(vault.path):
            return False
        return Vault.read_header(vault.path) == vault.header

    def vaults(self) -> list[str]:
        return vault_names(self.workspace.root)

    def select_vault(self, name: str) -> None:
        self.vault_name = check_vault_name(name)

    def has_vault(self) -> bool:
        return has_vault(self.workspace, self.vault_name)

    def create_vault(self, passphrase: str) -> list[str]:
        secret = check_new_passphrase(passphrase)
        _, sealed = create_workspace_vault(self.workspace, secret)
        self.passphrases.remember(vault_slot(DEFAULT_VAULT), secret)
        self.vault_name = DEFAULT_VAULT
        return sealed

    def create_named_vault(self, name: str, passphrase: str) -> str:
        secret = check_new_passphrase(passphrase)
        vault = create_vault(self.workspace.root, name, secret)
        self.workspace.db.audit("vault-init", None, str(vault.path))
        self.passphrases.remember(vault.slot, secret)
        self.vault_name = vault.name
        return vault.name

    def delete_vault(self) -> str:
        vault = self._vault()
        destroy_vault(vault)
        self.open_vaults.pop(vault.name, None)
        self.passphrases.forget(vault.slot)
        self.workspace.db.audit("vault-delete", None, vault.name)
        remaining = self.vaults()
        self.vault_name = remaining[0] if remaining else DEFAULT_VAULT
        return vault.name

    def vault_backup(self, dest: Path) -> BackupInfo:
        info = backup_vault(self.workspace.root, self.vault_name, dest)
        self.workspace.db.audit(BACKUP_AUDIT_ACTION, None, self.vault_name)
        return info

    def vault_restore(self, source: Path, name: str | None) -> str:
        info = restore_vault(self.workspace.root, source, name)
        restored = name or info.manifest.vault
        self.workspace.db.audit(RESTORE_AUDIT_ACTION, None, restored)
        self.vault_name = restored
        return restored

    def vault_view(self) -> VaultView:
        return VaultView(self._vault().entries(), self.sealed_slugs())

    def vault_check(self) -> list[str]:
        return self._vault().check()

    def seal_all_roots(self) -> list[str]:
        return seal_roots(self.workspace, self._vault())

    def seal_new_roots(self, slugs: list[str], vault: str = DEFAULT_VAULT) -> list[str]:
        if not slugs or not has_vault(self.workspace, vault):
            return []
        target = open_vault(self.workspace, self.passphrases, vault)
        return seal_roots(self.workspace, target, slugs)

    def toggle_seal(self, slug: str, into: str | None = None) -> str:
        ws = self.workspace
        if ws.record(slug).key_protection == KeyProtection.VAULT:
            unseal_ca(ws, open_key_vault(ws, slug, self.passphrases), slug)
            return f"Key of {slug} restored to the store"
        vault = open_vault(ws, self.passphrases, into) if into else self._vault()
        seal_ca(ws, vault, slug)
        return f"Key of {slug} sealed in vault {vault.name}"

    def key_vault_of(self, slug: str) -> str:
        return key_vault(self.workspace, slug)

    def sealed_slugs(self, vault: str | None = None) -> list[str]:
        name = self.vault_name if vault is None else vault
        ws = self.workspace
        return [
            r.slug
            for r in ws.cas()
            if r.key_protection == KeyProtection.VAULT and key_vault(ws, r.slug) == name
        ]

    def vault_status(self) -> VaultStatus | None:
        path = vault_dir(self.workspace.root, self.vault_name)
        if not Vault.exists(path):
            return None
        header = Vault.read_header(path)
        kdf = header.kdf or _first_custodian_kdf(header.split)
        sealed = self.sealed_slugs()
        return VaultStatus(self.vault_name, path, header.created_at, kdf, sealed, policy_of(header))

    def vault_put_file(self, source: Path, name: str | None, wipe_source: bool) -> str:
        vault = self._vault()
        return files.put_file(vault, source, name or None, wipe_source)[0]

    def vault_put_secret(self, name: str, secret: str) -> VaultEntry:
        return files.put_secret(self._vault(), name, secret)

    def vault_extract(self, name: str, destination: Path, overwrite: bool) -> Path:
        vault = self._vault()
        return files.extract(vault, name, destination, overwrite)

    def vault_secret_text(self, name: str) -> str:
        vault = self._vault()
        if vault.entries()[name].kind != VaultEntryKind.SECRET:
            raise InputError(f"{name} is not a text secret; extract it to a file instead")
        return vault.get(name).decode()

    def vault_remove(self, name: str) -> VaultEntry:
        return files.remove_entry(self._vault(), name)


def _first_custodian_kdf(split: SplitPolicy | None) -> KdfParams:
    if split is None:
        raise VaultIntegrityError("Vault header has no key derivation")
    return split.custodians[0].kdf

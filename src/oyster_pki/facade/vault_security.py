from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from oyster_pki.domain.constants import VAULT_SLOT
from oyster_pki.domain.factors import Credentials
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.session.keyring import KernelKeyring
from oyster_pki.features.session.provider import SessionPassphrases
from oyster_pki.features.vault import protection
from oyster_pki.features.vault.ca_keys import open_vault
from oyster_pki.features.vault.container import Vault
from oyster_pki.features.vault.protection import Custodians, TotpEnrollment, read_key_file


@dataclass(frozen=True)
class FactorAnswer:
    passphrase: str = ""
    custodians: dict[str, str] = field(default_factory=dict)
    key_file: Path | None = None
    code: str = ""


@dataclass(frozen=True)
class SplitAnswer:
    custodians: Custodians
    threshold: int


def credentials_from(answer: FactorAnswer) -> Credentials:
    return Credentials(
        passphrase=answer.passphrase.encode() or None,
        custodians={name: value.encode() for name, value in answer.custodians.items() if value},
        key_file=read_key_file(answer.key_file) if answer.key_file else None,
        code=answer.code.strip() or None,
    )


class VaultSecurity:
    """Split passphrase, key file and authenticator use cases of the controller."""

    passphrases: SessionPassphrases
    keyring: KernelKeyring

    @property
    def workspace(self) -> Workspace:
        raise NotImplementedError

    def offer_factors(self, answer: FactorAnswer) -> None:
        self.passphrases.offer(credentials_from(answer))

    def _reprotect(self, change: Callable[[Vault], bytes | None]) -> None:
        token = change(open_vault(self.workspace, self.passphrases))
        self.keyring.remove(VAULT_SLOT)
        self.passphrases.forget(VAULT_SLOT)
        if token is not None:
            self.passphrases.remember(VAULT_SLOT, token)

    def vault_change_passphrase(self, new_passphrase: str) -> None:
        self._reprotect(lambda vault: protection.set_passphrase(vault, new_passphrase))
        self.workspace.db.audit("vault-passwd", None, "single passphrase")

    def vault_split(self, custodians: Custodians, threshold: int) -> None:
        self._reprotect(lambda vault: protection.set_split(vault, custodians, threshold))
        detail = f"{threshold} of {len(custodians)} custodians"
        self.workspace.db.audit("vault-split", None, detail)

    def vault_add_key_file(self, target: Path) -> Path:
        root = self.workspace.root
        self._reprotect(lambda vault: protection.add_key_file(vault, target, root))
        self.workspace.db.audit("vault-key-file", None, "added")
        return target

    def vault_remove_key_file(self) -> None:
        self._reprotect(protection.remove_key_file)
        self.workspace.db.audit("vault-key-file", None, "removed")

    def totp_begin(self) -> TotpEnrollment:
        return protection.begin_totp(self.workspace.root.name)

    def totp_enable(self, secret: str, code: str) -> list[str]:
        codes: list[str] = []

        def change(vault: Vault) -> bytes | None:
            enabled = protection.enable_totp(vault, secret, code, time.time())
            codes.extend(enabled.recovery_codes)
            return enabled.token

        self._reprotect(change)
        self.workspace.db.audit("vault-totp", None, "enabled")
        return codes

    def totp_disable(self, code: str) -> None:
        self._reprotect(lambda vault: protection.disable_totp(vault, code, time.time()))
        self.workspace.db.audit("vault-totp", None, "disabled")

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from oyster_pki.domain.constants import (
    DEFAULT_VAULT,
    SECRET_FILE_MODE,
    VAULT_DIR,
    VAULT_HEADER_FILE,
    VAULT_KEY_BYTES,
    JournalAction,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    FactorError,
    NotFoundError,
    VaultIntegrityError,
    WrongPassphraseError,
)
from oyster_pki.domain.factors import Credentials, TotpConfig
from oyster_pki.domain.vault import (
    VaultHeader,
    VaultIndex,
)
from oyster_pki.domain.vault_names import vault_label, vault_slot
from oyster_pki.domain.vault_protect import (
    Protection,
    assemble,
    credentials_token,
    current_protection,
    new_vault_id,
    open_totp,
    passphrase_protection,
    policy_of,
    unwrap_key,
)
from oyster_pki.features.inventory.db import now_iso
from oyster_pki.features.inventory.store import ensure_dir, write_atomic
from oyster_pki.features.session.provider import FactorProvider, VaultFactorsNeeded
from oyster_pki.features.vault.entries import EntryStore
from oyster_pki.features.vault.objects import ObjectStore
from oyster_pki.features.vault.protection import check_code

if TYPE_CHECKING:
    from oyster_pki.features.issuance import PassphraseProvider


def vault_path(root: Path) -> Path:
    return root / VAULT_DIR


class Vault(EntryStore):
    """Encrypted store: scrypt-wrapped data key, AES-256-GCM index and objects."""

    def __init__(
        self,
        path: Path,
        header: VaultHeader,
        data_key: bytes,
        secret: bytes,
        name: str = DEFAULT_VAULT,
    ) -> None:
        self.path = path
        self.name = name
        self.header = header
        self._key = data_key
        self._secret = secret
        self._objects = ObjectStore(path, data_key, header.vault_id)

    @property
    def slot(self) -> str:
        return vault_slot(self.name)

    @staticmethod
    def exists(path: Path) -> bool:
        return (path / VAULT_HEADER_FILE).is_file()

    @staticmethod
    def read_header(path: Path) -> VaultHeader:
        if not Vault.exists(path):
            raise NotFoundError(f"No vault at {path}. Run: oyster vault init")
        try:
            return VaultHeader.model_validate_json((path / VAULT_HEADER_FILE).read_bytes())
        except ValidationError as exc:
            raise VaultIntegrityError(f"Vault header at {path} is corrupt") from exc

    @classmethod
    def create(cls, path: Path, passphrase: bytes, name: str = DEFAULT_VAULT) -> Vault:
        if cls.exists(path):
            raise AlreadyExistsError(f"A vault already exists at {path}")
        data_key = secrets.token_bytes(VAULT_KEY_BYTES)
        header = assemble(new_vault_id(), now_iso(), data_key, passphrase_protection(passphrase))
        ensure_dir(path)
        vault = cls(path, header, data_key, passphrase, name)
        ensure_dir(vault._objects.folder)
        vault._objects.write_index(VaultIndex())
        vault._write_header(header)
        vault.log(JournalAction.CREATED, "", f"vault {name}")
        return vault

    @classmethod
    def unlock(cls, path: Path, passphrase: bytes, name: str = DEFAULT_VAULT) -> Vault:
        header = cls.read_header(path)
        data_key = unwrap_key(header, passphrase)
        if data_key is None:
            raise WrongPassphraseError("Wrong vault passphrase")
        return cls(path, header, data_key, passphrase, name)

    @classmethod
    def open(cls, path: Path, provider: PassphraseProvider, name: str = DEFAULT_VAULT) -> Vault:
        return cls.open_session(path, provider, name)[0]

    @classmethod
    def open_session(
        cls, path: Path, provider: PassphraseProvider, name: str = DEFAULT_VAULT
    ) -> tuple[Vault, bytes]:
        header = cls.read_header(path)
        slot = vault_slot(name)
        found: list[bytes] = []

        def check(candidate: bytes) -> bool:
            data_key = unwrap_key(header, candidate)
            if data_key is not None:
                found.append(data_key)
            return data_key is not None

        if not header.has_factors:
            passphrase = provider.passphrase(slot, vault_label(name), check)
            return cls(path, header, found[-1], passphrase, name), passphrase
        if not isinstance(provider, FactorProvider):
            raise VaultFactorsNeeded(policy_of(header), vault=name)
        unlock = cls._factor_unlock(path, header, found, name)
        token = provider.vault_token(slot, policy_of(header), unlock, check)
        return cls(path, cls.read_header(path), found[-1], token, name), token

    @classmethod
    def _factor_unlock(
        cls, path: Path, header: VaultHeader, found: list[bytes], name: str
    ) -> Callable[[Credentials], bytes]:
        def unlock(creds: Credentials) -> bytes:
            token = credentials_token(header, creds)
            data_key = unwrap_key(header, token)
            if data_key is None:
                what = "passphrase" if header.kdf else "custodian passphrases"
                raise FactorError(f"The {what} did not unlock the vault")
            check_code(cls(path, header, data_key, token, name), creds.code, time.time())
            found.append(data_key)
            return token

        return unlock

    def protection(self) -> Protection:
        return current_protection(self.header, self._secret)

    def totp_config(self) -> TotpConfig | None:
        return open_totp(self._key, self.header)

    @property
    def data_key(self) -> bytes:
        return self._key

    def reprotect(self, protection: Protection, passphrase: bytes | None = None) -> bytes | None:
        with self._locked():
            header = assemble(self.header.vault_id, self.header.created_at, self._key, protection)
            self._write_header(header)
            self.header = header
        self.log(JournalAction.PROTECTION, "", "unlock factors changed")
        secret = protection.token if header.has_factors else passphrase
        if secret is not None:
            self._secret = secret
        return secret

    def _write_header(self, header: VaultHeader) -> None:
        data = header.model_dump_json(indent=2, exclude_none=True).encode()
        write_atomic(self.path / VAULT_HEADER_FILE, data, SECRET_FILE_MODE)

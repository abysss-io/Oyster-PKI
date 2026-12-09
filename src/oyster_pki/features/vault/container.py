from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from oyster_pki.domain.constants import (
    SECRET_FILE_MODE,
    VAULT_DIR,
    VAULT_HEADER_FILE,
    VAULT_ID_BYTES,
    VAULT_INDEX_FILE,
    VAULT_KEY_BYTES,
    VAULT_LABEL,
    VAULT_LOCK_FILE,
    VAULT_MAX_ENTRY_BYTES,
    VAULT_OBJECT_SUFFIX,
    VAULT_OBJECTS_DIR,
    VAULT_SLOT,
    VaultEntryKind,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    FactorError,
    InputError,
    NotFoundError,
    VaultIntegrityError,
    WrongPassphraseError,
)
from oyster_pki.domain.factors import Credentials, TotpConfig
from oyster_pki.domain.vault import (
    VaultEntry,
    VaultHeader,
    VaultIndex,
    check_entry_name,
    decrypt_index,
    digest,
    encrypt_index,
    object_aad,
    open_sealed,
    seal,
)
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
from oyster_pki.features.inventory.filelock import exclusive
from oyster_pki.features.inventory.store import ensure_dir, shred, write_atomic
from oyster_pki.features.session.provider import FactorProvider, VaultFactorsNeeded
from oyster_pki.features.vault.protection import check_code

if TYPE_CHECKING:
    from oyster_pki.features.issuance import PassphraseProvider


def vault_path(root: Path) -> Path:
    return root / VAULT_DIR


class Vault:
    """Encrypted store: scrypt-wrapped data key, AES-256-GCM index and objects."""

    def __init__(self, path: Path, header: VaultHeader, data_key: bytes, secret: bytes) -> None:
        self.path = path
        self.header = header
        self._key = data_key
        self._secret = secret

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
    def create(cls, path: Path, passphrase: bytes) -> Vault:
        if cls.exists(path):
            raise AlreadyExistsError(f"A vault already exists at {path}")
        data_key = secrets.token_bytes(VAULT_KEY_BYTES)
        header = assemble(new_vault_id(), now_iso(), data_key, passphrase_protection(passphrase))
        ensure_dir(path)
        ensure_dir(path / VAULT_OBJECTS_DIR)
        vault = cls(path, header, data_key, passphrase)
        vault._write_index(VaultIndex())
        vault._write_header(header)
        return vault

    @classmethod
    def unlock(cls, path: Path, passphrase: bytes) -> Vault:
        header = cls.read_header(path)
        data_key = unwrap_key(header, passphrase)
        if data_key is None:
            raise WrongPassphraseError("Wrong vault passphrase")
        return cls(path, header, data_key, passphrase)

    @classmethod
    def open(cls, path: Path, provider: PassphraseProvider) -> Vault:
        return cls.open_session(path, provider)[0]

    @classmethod
    def open_session(cls, path: Path, provider: PassphraseProvider) -> tuple[Vault, bytes]:
        header = cls.read_header(path)
        found: list[bytes] = []

        def check(candidate: bytes) -> bool:
            data_key = unwrap_key(header, candidate)
            if data_key is not None:
                found.append(data_key)
            return data_key is not None

        if not header.has_factors:
            passphrase = provider.passphrase(VAULT_SLOT, VAULT_LABEL, check)
            return cls(path, header, found[-1], passphrase), passphrase
        if not isinstance(provider, FactorProvider):
            raise VaultFactorsNeeded(policy_of(header))
        unlock = cls._factor_unlock(path, header, found)
        token = provider.vault_token(policy_of(header), unlock, check)
        return cls(path, cls.read_header(path), found[-1], token), token

    @classmethod
    def _factor_unlock(
        cls, path: Path, header: VaultHeader, found: list[bytes]
    ) -> Callable[[Credentials], bytes]:
        def unlock(creds: Credentials) -> bytes:
            token = credentials_token(header, creds)
            data_key = unwrap_key(header, token)
            if data_key is None:
                what = "passphrase" if header.kdf else "custodian passphrases"
                raise FactorError(f"The {what} did not unlock the vault")
            check_code(cls(path, header, data_key, token), creds.code, time.time())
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
        secret = protection.token if header.has_factors else passphrase
        if secret is not None:
            self._secret = secret
        return secret

    def entries(self) -> dict[str, VaultEntry]:
        return dict(self._read_index().entries)

    def put(
        self,
        name: str,
        data: bytes,
        kind: VaultEntryKind,
        origin: str | None = None,
        replace: bool = False,
    ) -> VaultEntry:
        check_entry_name(name, kind)
        if len(data) > VAULT_MAX_ENTRY_BYTES:
            raise InputError(f"Vault entries are limited to {VAULT_MAX_ENTRY_BYTES} bytes")
        with self._locked():
            index = self._read_index()
            previous = index.entries.get(name)
            if previous is not None and not replace:
                raise AlreadyExistsError(f"Vault entry {name!r} already exists")
            entry = self._write_object(data, kind, origin)
            self._write_index(index.with_entry(name, entry))
        if previous is not None:
            self._delete_object(previous.object_id)
        return entry

    def get(self, name: str) -> bytes:
        entry = self._read_index().entries.get(name)
        if entry is None:
            raise NotFoundError(f"No vault entry named {name!r}")
        return self._read_object(name, entry)

    def remove(self, name: str) -> VaultEntry:
        with self._locked():
            index = self._read_index()
            entry = index.entries.get(name)
            if entry is None:
                raise NotFoundError(f"No vault entry named {name!r}")
            self._write_index(index.without(name))
        self._delete_object(entry.object_id)
        return entry

    def rename(self, old: str, new: str) -> None:
        with self._locked():
            index = self._read_index()
            entry = index.entries.get(old)
            if entry is None:
                raise NotFoundError(f"No vault entry named {old!r}")
            if new in index.entries:
                raise AlreadyExistsError(f"Vault entry {new!r} already exists")
            check_entry_name(new, entry.kind)
            self._write_index(index.without(old).with_entry(new, entry))

    def check(self) -> list[str]:
        index = self._read_index()
        problems: list[str] = []
        for name, entry in sorted(index.entries.items()):
            try:
                self._read_object(name, entry)
            except VaultIntegrityError as exc:
                problems.append(str(exc))
        known = {e.object_id for e in index.entries.values()}
        for path in sorted(self._objects().glob(f"*{VAULT_OBJECT_SUFFIX}")):
            if path.stem not in known:
                problems.append(f"Orphan vault object {path.name} (not in the index)")
        return problems

    def _objects(self) -> Path:
        return self.path / VAULT_OBJECTS_DIR

    def _object_path(self, object_id: str) -> Path:
        return self._objects() / f"{object_id}{VAULT_OBJECT_SUFFIX}"

    def _write_object(self, data: bytes, kind: VaultEntryKind, origin: str | None) -> VaultEntry:
        object_id = secrets.token_hex(VAULT_ID_BYTES)
        blob = seal(self._key, data, object_aad(self.header.vault_id, object_id))
        write_atomic(self._object_path(object_id), blob, SECRET_FILE_MODE)
        return VaultEntry(
            object_id=object_id,
            kind=kind,
            size=len(data),
            sha256=digest(data),
            created_at=now_iso(),
            origin=origin,
        )

    def _read_object(self, name: str, entry: VaultEntry) -> bytes:
        path = self._object_path(entry.object_id)
        if not path.is_file():
            raise VaultIntegrityError(f"Vault object of {name!r} is missing")
        aad = object_aad(self.header.vault_id, entry.object_id)
        data = open_sealed(self._key, path.read_bytes(), aad, f"entry {name!r}")
        if digest(data) != entry.sha256:
            raise VaultIntegrityError(f"Vault entry {name!r} does not match its checksum")
        return data

    def _delete_object(self, object_id: str) -> None:
        shred(self._object_path(object_id))

    def _read_index(self) -> VaultIndex:
        path = self.path / VAULT_INDEX_FILE
        if not path.is_file():
            raise VaultIntegrityError(f"Vault index missing at {path}")
        return decrypt_index(self._key, self.header.vault_id, path.read_bytes())

    def _write_index(self, index: VaultIndex) -> None:
        blob = encrypt_index(self._key, self.header.vault_id, index)
        write_atomic(self.path / VAULT_INDEX_FILE, blob, SECRET_FILE_MODE)

    def _write_header(self, header: VaultHeader) -> None:
        data = header.model_dump_json(indent=2, exclude_none=True).encode()
        write_atomic(self.path / VAULT_HEADER_FILE, data, SECRET_FILE_MODE)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with exclusive(self.path / VAULT_LOCK_FILE, SECRET_FILE_MODE):
            yield

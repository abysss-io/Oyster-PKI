from __future__ import annotations

import secrets
from dataclasses import dataclass
from pathlib import Path

from oyster_pki.domain.constants import (
    SECRET_FILE_MODE,
    VAULT_ID_BYTES,
    VAULT_INDEX_FILE,
    VAULT_JOURNAL_FILE,
    VAULT_OBJECT_SUFFIX,
    VAULT_OBJECTS_DIR,
)
from oyster_pki.domain.errors import VaultIntegrityError
from oyster_pki.domain.journal import Journal, decrypt_journal, encrypt_journal
from oyster_pki.domain.vault import (
    VaultIndex,
    decrypt_index,
    digest,
    encrypt_index,
    object_aad,
    open_sealed,
    seal,
)
from oyster_pki.features.inventory.store import shred, write_atomic


@dataclass(frozen=True)
class StoredObject:
    object_id: str
    size: int
    sha256: str


class ObjectStore:
    """Sealed blobs of one vault: objects, the index and the journal."""

    def __init__(self, root: Path, key: bytes, vault_id: str) -> None:
        self.root = root
        self._key = key
        self._vault_id = vault_id

    @property
    def folder(self) -> Path:
        return self.root / VAULT_OBJECTS_DIR

    def path(self, object_id: str) -> Path:
        return self.folder / f"{object_id}{VAULT_OBJECT_SUFFIX}"

    def write(self, data: bytes) -> StoredObject:
        object_id = secrets.token_hex(VAULT_ID_BYTES)
        blob = seal(self._key, data, object_aad(self._vault_id, object_id))
        write_atomic(self.path(object_id), blob, SECRET_FILE_MODE)
        return StoredObject(object_id, len(data), digest(data))

    def read(self, object_id: str, sha256: str | None, what: str) -> bytes:
        path = self.path(object_id)
        if not path.is_file():
            raise VaultIntegrityError(f"Vault object of {what} is missing")
        aad = object_aad(self._vault_id, object_id)
        data = open_sealed(self._key, path.read_bytes(), aad, what)
        if sha256 is not None and digest(data) != sha256:
            raise VaultIntegrityError(f"Vault {what} does not match its checksum")
        return data

    def delete(self, object_ids: set[str]) -> None:
        for object_id in sorted(object_ids):
            shred(self.path(object_id))

    def ids(self) -> set[str]:
        return {p.stem for p in self.folder.glob(f"*{VAULT_OBJECT_SUFFIX}")}

    def read_index(self) -> VaultIndex:
        path = self.root / VAULT_INDEX_FILE
        if not path.is_file():
            raise VaultIntegrityError(f"Vault index missing at {path}")
        return decrypt_index(self._key, self._vault_id, path.read_bytes())

    def write_index(self, index: VaultIndex) -> None:
        blob = encrypt_index(self._key, self._vault_id, index)
        write_atomic(self.root / VAULT_INDEX_FILE, blob, SECRET_FILE_MODE)

    def read_journal(self) -> Journal:
        path = self.root / VAULT_JOURNAL_FILE
        if not path.is_file():
            return Journal()
        return decrypt_journal(self._key, self._vault_id, path.read_bytes())

    def write_journal(self, journal: Journal) -> None:
        blob = encrypt_journal(self._key, self._vault_id, journal)
        write_atomic(self.root / VAULT_JOURNAL_FILE, blob, SECRET_FILE_MODE)

from __future__ import annotations

import re
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from oyster_pki.domain.constants import (
    VAULT_HEADER_FILE,
    VAULT_INDEX_FILE,
    VAULT_JOURNAL_FILE,
    VAULT_MAX_ENTRY_BYTES,
    VAULT_OBJECT_SUFFIX,
    VAULT_OBJECTS_DIR,
)
from oyster_pki.domain.errors import InputError

BACKUP_FORMAT: Final = "oyster-vault-backup"
BACKUP_VERSION: Final = 1
BACKUP_MANIFEST = "oyster-vault-backup.json"
BACKUP_SUFFIX = ".tar"
BACKUP_STAMP = "%Y%m%d-%H%M%S"
BACKUP_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
BACKUP_MAX_MEMBER_BYTES = VAULT_MAX_ENTRY_BYTES + 1024 * 1024
BACKUP_MAX_MEMBERS = 100_000
BACKUP_AUDIT_ACTION = "vault-backup"
RESTORE_AUDIT_ACTION = "vault-restore"
SHA256_HEX = r"^[0-9a-f]{64}$"
_TOP_FILES = (VAULT_HEADER_FILE, VAULT_INDEX_FILE, VAULT_JOURNAL_FILE)
_OBJECT = re.compile(
    rf"^{re.escape(VAULT_OBJECTS_DIR)}/[0-9a-f]{{8,128}}{re.escape(VAULT_OBJECT_SUFFIX)}$"
)


class BackupManifest(BaseModel):
    """Lists every file of the copy with its SHA-256; the files themselves stay encrypted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    format: Literal["oyster-vault-backup"]
    version: Literal[1]
    vault: str = Field(min_length=1, max_length=64)
    vault_id: str = Field(min_length=1, max_length=128)
    created_at: str = Field(min_length=1, max_length=64)
    files: dict[str, str] = Field(max_length=BACKUP_MAX_MEMBERS)


def vault_member(name: str) -> bool:
    """Only the files a vault is made of: no paths outside it, links or stray files."""
    return name in _TOP_FILES or bool(_OBJECT.match(name))


def check_member(name: str) -> str:
    if not vault_member(name):
        raise InputError(f"The backup contains an unexpected file: {name!r}")
    return name


def backup_file_name(vault: str, stamp: str) -> str:
    return f"oyster-vault-{vault}-{stamp}{BACKUP_SUFFIX}"

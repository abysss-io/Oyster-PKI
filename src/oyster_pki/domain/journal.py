from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from oyster_pki.domain.constants import (
    RECORD_TEXT_MAX,
    VAULT_FORMAT,
    VAULT_JOURNAL_MAX,
    VAULT_MAX_NAME_LENGTH,
    JournalAction,
)
from oyster_pki.domain.errors import VaultIntegrityError
from oyster_pki.domain.vault import open_sealed, seal

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class JournalEvent(BaseModel):
    model_config = _FROZEN
    at: str
    action: JournalAction
    entry: str = Field(default="", max_length=VAULT_MAX_NAME_LENGTH)
    detail: str = Field(default="", max_length=RECORD_TEXT_MAX)


class Journal(BaseModel):
    """Change log kept inside the vault, encrypted like the index; newest event last."""

    model_config = _FROZEN
    events: tuple[JournalEvent, ...] = ()

    def append(self, event: JournalEvent) -> Journal:
        return Journal(events=(*self.events, event)[-VAULT_JOURNAL_MAX:])


def journal_aad(vault_id: str) -> bytes:
    return f"{VAULT_FORMAT}/{vault_id}/journal".encode()


def encrypt_journal(data_key: bytes, vault_id: str, journal: Journal) -> bytes:
    return seal(data_key, journal.model_dump_json().encode(), journal_aad(vault_id))


def decrypt_journal(data_key: bytes, vault_id: str, blob: bytes) -> Journal:
    plain = open_sealed(data_key, blob, journal_aad(vault_id), "journal")
    try:
        return Journal.model_validate_json(plain)
    except ValidationError as exc:
        raise VaultIntegrityError("Vault journal is malformed") from exc

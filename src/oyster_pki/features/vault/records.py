from __future__ import annotations

from datetime import date

from pydantic import ValidationError

from oyster_pki.domain.constants import JournalAction, VaultEntryKind
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    InputError,
    NotFoundError,
    VaultIntegrityError,
)
from oyster_pki.domain.records import Attachment, Record, parse_otp
from oyster_pki.domain.vault import RecordInfo, Revision, VaultEntry
from oyster_pki.features.vault.container import Vault
from oyster_pki.features.vault.entries import Draft


def record_info(record: Record) -> RecordInfo:
    return RecordInfo(
        username=record.username,
        url=record.url,
        tags=record.tags,
        expires=record.expires.isoformat() if record.expires else None,
        otp=record.otp is not None,
        attachments=len(record.attachments),
    )


def _draft(record: Record) -> Draft:
    data = record.model_dump_json(exclude_defaults=True).encode()
    refs = tuple(a.object_id for a in record.attachments)
    return Draft(data, VaultEntryKind.RECORD, refs=refs, info=record_info(record))


def save_record(vault: Vault, name: str, record: Record, replace: bool = False) -> VaultEntry:
    if replace:
        _require_record(vault, name)
    return vault.store(name, _draft(record), replace=replace, keep_history=True)


def _require_record(vault: Vault, name: str) -> VaultEntry:
    entry = vault.entry(name)
    if entry.kind != VaultEntryKind.RECORD:
        raise InputError(f"{name!r} is a {entry.kind.value}, not a record")
    return entry


def parse_record(data: bytes, what: str) -> Record:
    try:
        return Record.model_validate_json(data)
    except ValidationError as exc:
        raise VaultIntegrityError(f"Record {what} is malformed") from exc


def load_record(vault: Vault, name: str) -> Record:
    _require_record(vault, name)
    return parse_record(vault.get(name), repr(name))


def attach(vault: Vault, name: str, file_name: str, data: bytes) -> Record:
    record = load_record(vault, name)
    if record.attachment(file_name) is not None:
        raise AlreadyExistsError(f"{name!r} already has an attachment named {file_name!r}")
    object_id, size, sha256 = vault.add_object(data)
    added = Attachment(name=file_name, object_id=object_id, size=size, sha256=sha256)
    updated = record.model_copy(update={"attachments": (*record.attachments, added)})
    save_record(vault, name, updated, replace=True)
    return updated


def detach(vault: Vault, name: str, file_name: str) -> Record:
    record = load_record(vault, name)
    _attachment(record, name, file_name)
    kept = tuple(a for a in record.attachments if a.name != file_name)
    updated = record.model_copy(update={"attachments": kept})
    save_record(vault, name, updated, replace=True)
    return updated


def _attachment(record: Record, name: str, file_name: str) -> Attachment:
    found = record.attachment(file_name)
    if found is None:
        raise NotFoundError(f"{name!r} has no attachment named {file_name!r}")
    return found


def attachment_data(vault: Vault, name: str, file_name: str) -> bytes:
    found = _attachment(load_record(vault, name), name, file_name)
    data = vault.read_object(found.object_id, found.sha256, f"attachment {file_name!r}")
    vault.log(JournalAction.EXTRACTED, name, f"attachment {file_name}")
    return data


def revisions(vault: Vault, name: str) -> tuple[Revision, ...]:
    return _require_record(vault, name).history


def revision_record(vault: Vault, name: str, position: int) -> Record:
    _require_record(vault, name)
    data, _ = vault.read_revision(name, position)
    return parse_record(data, f"revision {position + 1} of {name!r}")


def restore(vault: Vault, name: str, position: int) -> Record:
    record = revision_record(vault, name, position)
    save_record(vault, name, record, replace=True)
    vault.log(JournalAction.RESTORED, name, f"revision {position + 1}")
    return record


def _haystack(name: str, entry: VaultEntry) -> str:
    info = entry.info or RecordInfo()
    return " ".join((name, entry.kind.value, info.username, info.url, *info.tags)).casefold()


def search(entries: dict[str, VaultEntry], query: str) -> list[str]:
    """Every word must match the name, kind, username, URL or a tag (case-insensitive)."""
    words = query.casefold().split()
    return sorted(n for n, e in entries.items() if all(w in _haystack(n, e) for w in words))


def expired(entries: dict[str, VaultEntry], today: date) -> list[str]:
    return sorted(
        name
        for name, entry in entries.items()
        if entry.info and entry.info.expires and date.fromisoformat(entry.info.expires) <= today
    )


def build_record(values: dict[str, object]) -> Record:
    otp = values.get("otp")
    if isinstance(otp, str):
        values = {**values, "otp": parse_otp(otp) if otp.strip() else None}
    try:
        return Record.model_validate(values)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "record"
        raise InputError(f"{where}: {first['msg']}") from exc


def save_as(vault: Vault, name: str, record: Record, original: str | None) -> VaultEntry:
    """Create, update or rename-and-update a record in one call."""
    if original is None:
        return save_record(vault, name, record)
    if original != name:
        vault.rename(original, name)
    return save_record(vault, name, record, replace=True)

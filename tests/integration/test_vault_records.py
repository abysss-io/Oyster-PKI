from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from oyster_pki.domain.constants import (
    VAULT_HISTORY_MAX,
    VAULT_JOURNAL_FILE,
    VAULT_OBJECTS_DIR,
    JournalAction,
    VaultEntryKind,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    InputError,
    NotFoundError,
    VaultIntegrityError,
)
from oyster_pki.domain.records import CustomField, Record, parse_otp
from oyster_pki.domain.vault import VaultIndex
from oyster_pki.features.vault import records
from oyster_pki.features.vault.container import Vault
from tests.conftest import VAULT_BYTES

NAME = "Servers/db primary"


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    return Vault.create(tmp_path / "v", VAULT_BYTES)


def _record(password: str = "s3cret-one", **extra: object) -> Record:
    values: dict[str, object] = {
        "username": "admin",
        "password": password,
        "url": "https://db.acme.lan",
        "tags": ["prod", "db"],
        **extra,
    }
    return records.build_record(values)


def _objects(vault: Vault) -> set[str]:
    return {p.stem for p in (vault.path / VAULT_OBJECTS_DIR).glob("*.bin")}


def test_record_roundtrip_and_index_info(vault: Vault) -> None:
    fields = (CustomField(name="PIN", value="4242", protected=True),)
    record = _record(fields=fields, otp=parse_otp("JBSWY3DPEHPK3PXP"), expires=date(2030, 1, 1))
    records.save_record(vault, NAME, record)

    reopened = Vault.unlock(vault.path, VAULT_BYTES)
    assert records.load_record(reopened, NAME) == record
    info = reopened.entries()[NAME].info
    assert info is not None and info.username == "admin" and info.otp
    assert info.tags == ("prod", "db") and info.expires == "2030-01-01"
    with pytest.raises(AlreadyExistsError):
        records.save_record(vault, NAME, record)


def test_updates_keep_capped_history_and_restore(vault: Vault) -> None:
    records.save_record(vault, NAME, _record("v0"))
    for number in range(1, VAULT_HISTORY_MAX + 3):
        records.save_record(vault, NAME, _record(f"v{number}"), replace=True)

    history = records.revisions(vault, NAME)
    assert len(history) == VAULT_HISTORY_MAX
    assert records.revision_record(vault, NAME, 0).password == f"v{VAULT_HISTORY_MAX + 1}"
    assert len(_objects(vault)) == VAULT_HISTORY_MAX + 1
    records.restore(vault, NAME, 2)
    assert records.load_record(vault, NAME).password == f"v{VAULT_HISTORY_MAX - 1}"
    assert vault.entries()[NAME].updated_at is not None
    assert vault.check() == []
    with pytest.raises(NotFoundError):
        records.revision_record(vault, NAME, VAULT_HISTORY_MAX)


def test_attachments_survive_history_and_are_shredded_last(vault: Vault) -> None:
    records.save_record(vault, NAME, _record())
    records.attach(vault, NAME, "id_ed25519", b"KEY DATA")
    with pytest.raises(AlreadyExistsError):
        records.attach(vault, NAME, "id_ed25519", b"again")
    assert records.attachment_data(vault, NAME, "id_ed25519") == b"KEY DATA"

    records.detach(vault, NAME, "id_ed25519")
    assert records.load_record(vault, NAME).attachments == ()
    records.restore(vault, NAME, 0)
    assert records.attachment_data(vault, NAME, "id_ed25519") == b"KEY DATA"

    vault.remove(NAME)
    assert _objects(vault) == set()
    assert vault.check() == []


def test_detach_unknown_and_wrong_kind(vault: Vault) -> None:
    records.save_record(vault, NAME, _record())
    vault.put("api-token", b"t", VaultEntryKind.SECRET)
    with pytest.raises(NotFoundError):
        records.detach(vault, NAME, "nope")
    with pytest.raises(InputError, match="secret"):
        records.load_record(vault, "api-token")
    with pytest.raises(InputError, match="secret"):
        records.save_record(vault, "api-token", _record(), replace=True)


def test_save_as_renames_then_updates(vault: Vault) -> None:
    records.save_as(vault, NAME, _record("one"), None)
    records.save_as(vault, "Servers/db replica", _record("two"), NAME)

    assert NAME not in vault.entries()
    assert records.load_record(vault, "Servers/db replica").password == "two"
    assert len(records.revisions(vault, "Servers/db replica")) == 1


def test_search_and_expiry(vault: Vault) -> None:
    records.save_record(vault, NAME, _record(expires=date(2000, 1, 1)))
    records.save_record(vault, "Web/shop", records.build_record({"url": "https://shop.example"}))
    vault.put("notes/wifi", b"x", VaultEntryKind.SECRET)
    entries = vault.entries()

    assert records.search(entries, "PROD db") == [NAME]
    assert records.search(entries, "shop.example") == ["Web/shop"]
    assert records.search(entries, "secret") == ["notes/wifi"]
    assert records.search(entries, "") == sorted(entries)
    assert records.expired(entries, date(2024, 1, 1)) == [NAME]


def test_journal_records_changes_without_secrets(vault: Vault) -> None:
    records.save_record(vault, NAME, _record("TOPSECRET"))
    records.save_record(vault, NAME, _record("TOPSECRET2"), replace=True)
    vault.rename(NAME, "Servers/db")
    vault.remove("Servers/db")

    actions = [e.action for e in vault.journal().events]
    assert actions == [
        JournalAction.CREATED,
        JournalAction.CREATED,
        JournalAction.UPDATED,
        JournalAction.RENAMED,
        JournalAction.DELETED,
    ]
    raw = (vault.path / VAULT_JOURNAL_FILE).read_bytes()
    assert b"TOPSECRET" not in raw and b"Servers" not in raw
    assert "TOPSECRET" not in vault.journal().model_dump_json()


def test_tampered_journal_is_reported(vault: Vault) -> None:
    path = vault.path / VAULT_JOURNAL_FILE
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 1
    path.write_bytes(bytes(blob))
    assert any("journal" in p for p in vault.check())
    with pytest.raises(VaultIntegrityError):
        vault.journal()


def test_plain_vaults_keep_a_legacy_readable_index(vault: Vault) -> None:
    vault.put("note", b"hello", VaultEntryKind.SECRET)
    index = vault._objects.read_index()
    dumped = index.model_dump_json(exclude_defaults=True)
    assert "history" not in dumped and "refs" not in dumped and "info" not in dumped
    assert VaultIndex.model_validate_json(dumped) == index

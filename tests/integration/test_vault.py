from __future__ import annotations

from pathlib import Path

import pytest

from oyster_pki.domain.constants import (
    VAULT_HEADER_FILE,
    VAULT_INDEX_FILE,
    VAULT_OBJECTS_DIR,
    CertRole,
    KeyProtection,
    VaultEntryKind,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    InputError,
    KeyUnavailableError,
    NotFoundError,
    PolicyError,
    VaultIntegrityError,
    WrongPassphraseError,
)
from oyster_pki.features.ca.service import CAOptions, create_ca, offline_export
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.lifecycle.doctor import doctor
from oyster_pki.features.lifecycle.renew import renew
from oyster_pki.features.vault.ca_keys import (
    ca_key_entry,
    create_workspace_vault,
    seal_ca,
    unseal_ca,
)
from oyster_pki.features.vault.container import Vault, vault_path
from oyster_pki.features.vault.files import extract, put_file, put_secret, remove_entry
from oyster_pki.features.vault.protection import set_passphrase
from tests.conftest import PASS_BYTES, VAULT_BYTES, StaticProvider, assert_mode, posix_only

ROOT = "acme-root-ca"


class TwoPassProvider(StaticProvider):
    def passphrase(self, slug: str, label: str, check: object) -> bytes:
        self.passphrase_value = VAULT_BYTES if slug.startswith(":") else PASS_BYTES
        return super().passphrase(slug, label, check)  # type: ignore[arg-type]


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    return Vault.create(tmp_path / "v", VAULT_BYTES)


@pytest.fixture
def two() -> TwoPassProvider:
    return TwoPassProvider()


def _object(vault: Vault, name: str) -> Path:
    return vault.path / VAULT_OBJECTS_DIR / f"{vault.entries()[name].object_id}.bin"


def test_create_layout_and_permissions(vault: Vault) -> None:
    for item in (VAULT_HEADER_FILE, VAULT_INDEX_FILE):
        assert_mode(vault.path / item, 0o600)
    for folder in (vault.path, vault.path / VAULT_OBJECTS_DIR):
        assert_mode(folder, 0o700)
    with pytest.raises(AlreadyExistsError):
        Vault.create(vault.path, VAULT_BYTES)


def test_put_get_list_remove(vault: Vault) -> None:
    vault.put("notes/a", b"alpha", VaultEntryKind.SECRET)
    reopened = Vault.unlock(vault.path, VAULT_BYTES)

    assert reopened.get("notes/a") == b"alpha"
    assert reopened.entries()["notes/a"].size == 5
    path = _object(reopened, "notes/a")
    reopened.remove("notes/a")
    assert not path.exists() and reopened.entries() == {}
    with pytest.raises(NotFoundError):
        reopened.get("notes/a")


def test_plaintext_never_on_disk(vault: Vault) -> None:
    vault.put("secret-name", b"TOP-SECRET-MARKER", VaultEntryKind.SECRET)
    for path in vault.path.rglob("*"):
        if path.is_file():
            assert b"TOP-SECRET-MARKER" not in path.read_bytes()
            assert b"secret-name" not in path.read_bytes()


def test_wrong_passphrase_and_missing_vault(vault: Vault, tmp_path: Path) -> None:
    with pytest.raises(WrongPassphraseError):
        Vault.unlock(vault.path, b"not the passphrase")
    with pytest.raises(NotFoundError):
        Vault.unlock(tmp_path / "none", VAULT_BYTES)


def test_duplicate_replace_and_rename(vault: Vault) -> None:
    vault.put("a", b"1", VaultEntryKind.FILE)
    with pytest.raises(AlreadyExistsError):
        vault.put("a", b"2", VaultEntryKind.FILE)
    old = _object(vault, "a")
    vault.put("a", b"2", VaultEntryKind.FILE, replace=True)
    vault.rename("a", "b")

    assert not old.exists() and vault.get("b") == b"2" and "a" not in vault.entries()


def test_tampered_object_detected(vault: Vault) -> None:
    vault.put("a", b"payload", VaultEntryKind.FILE)
    path = _object(vault, "a")
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(bytes(data))

    with pytest.raises(VaultIntegrityError):
        vault.get("a")
    assert len(vault.check()) == 1


def test_swapped_objects_detected(vault: Vault) -> None:
    vault.put("a", b"first", VaultEntryKind.FILE)
    vault.put("b", b"second", VaultEntryKind.FILE)
    path_a, path_b = _object(vault, "a"), _object(vault, "b")
    blob_a = path_a.read_bytes()
    path_a.write_bytes(path_b.read_bytes())
    path_b.write_bytes(blob_a)

    assert len(vault.check()) == 2


def test_missing_and_orphan_objects_reported(vault: Vault) -> None:
    vault.put("a", b"x", VaultEntryKind.FILE)
    _object(vault, "a").unlink()
    (vault.path / VAULT_OBJECTS_DIR / ("f" * 32 + ".bin")).write_bytes(b"junk")

    problems = vault.check()
    assert any("missing" in p for p in problems) and any("Orphan" in p for p in problems)


def test_corrupt_header_and_index(vault: Vault) -> None:
    (vault.path / VAULT_INDEX_FILE).write_bytes(b"\0" * 40)
    with pytest.raises(VaultIntegrityError):
        vault.entries()
    (vault.path / VAULT_HEADER_FILE).write_text("{}")
    with pytest.raises(VaultIntegrityError):
        Vault.unlock(vault.path, VAULT_BYTES)


def test_change_passphrase(vault: Vault) -> None:
    vault.put("a", b"x", VaultEntryKind.FILE)
    set_passphrase(vault, "brand new long passphrase")

    assert Vault.unlock(vault.path, b"brand new long passphrase").get("a") == b"x"
    with pytest.raises(WrongPassphraseError):
        Vault.unlock(vault.path, VAULT_BYTES)


def test_put_file_shred_and_extract(vault: Vault, tmp_path: Path) -> None:
    source = tmp_path / "passwords.csv"
    source.write_text("alice,secret\n")
    name, entry = put_file(vault, source, wipe_source=True)
    assert not source.exists() and entry.kind == VaultEntryKind.FILE

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    out = extract(vault, name, out_dir)
    assert out.read_text() == "alice,secret\n"
    assert_mode(out, 0o600)
    with pytest.raises(AlreadyExistsError):
        extract(vault, name, out_dir)


@posix_only
def test_put_file_rejects_symlink_and_empty_secret(vault: Vault, tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.write_text("x")
    (tmp_path / "link").symlink_to(target)
    with pytest.raises(InputError):
        put_file(vault, tmp_path / "link")
    with pytest.raises(InputError):
        put_secret(vault, "empty", "")


def test_seal_and_unseal_root(ws: Workspace, two: TwoPassProvider) -> None:
    vault, sealed = create_workspace_vault(ws, VAULT_BYTES)
    key_file = ws.store.key_path(CertRole.ROOT, ROOT)

    assert sealed == [ROOT] and not key_file.exists()
    assert ws.record(ROOT).key_protection == KeyProtection.VAULT
    assert doctor(ws).ok
    unseal_ca(ws, vault, ROOT)
    assert key_file.is_file() and ws.record(ROOT).key_protection == KeyProtection.OWN
    assert ca_key_entry(ROOT) not in vault.entries()


def test_remove_refuses_live_ca_key(ws: Workspace, two: TwoPassProvider) -> None:
    vault, _ = create_workspace_vault(ws, VAULT_BYTES)
    with pytest.raises(PolicyError, match="unseal"):
        remove_entry(vault, ca_key_entry(ROOT))
    renew(ws, ROOT, two, rekey=True)
    archived = next(n for n in vault.entries() if "@" in n)

    assert remove_entry(vault, archived).kind == VaultEntryKind.CA_KEY


def test_seal_refuses_non_ca_and_double_seal(ws: Workspace) -> None:
    vault, _ = create_workspace_vault(ws, VAULT_BYTES)
    with pytest.raises(KeyUnavailableError):
        seal_ca(ws, vault, ROOT)
    with pytest.raises(PolicyError):
        unseal_ca(ws, vault, "acme-server-ca")


def test_sealed_root_still_signs(ws: Workspace, two: TwoPassProvider) -> None:
    create_workspace_vault(ws, VAULT_BYTES)
    opts = CAOptions(name="Second Intermediate", role=CertRole.INTERMEDIATE, parent=ROOT)
    outcome = create_ca(ws, opts, PASS_BYTES, two)

    assert outcome.record.parent_slug == ROOT and ":vault" in two.calls


def test_rekey_sealed_root_archives_old_key(ws: Workspace, two: TwoPassProvider) -> None:
    vault, _ = create_workspace_vault(ws, VAULT_BYTES)
    old_serial = ws.record(ROOT).serial
    renew(ws, ROOT, two, rekey=True)

    names = vault.entries()
    assert ca_key_entry(ROOT) in names and f"{ca_key_entry(ROOT)}@{old_serial}" in names
    assert not ws.store.key_path(CertRole.ROOT, ROOT).exists()


def test_offline_export_from_vault(ws: Workspace, two: TwoPassProvider, tmp_path: Path) -> None:
    vault, _ = create_workspace_vault(ws, VAULT_BYTES)
    usb = tmp_path / "usb"
    usb.mkdir()
    with pytest.raises(KeyUnavailableError):
        offline_export(ws, ROOT, usb)
    offline_export(ws, ROOT, usb, two)

    assert (usb / f"{ROOT}.key.pem").is_file() and ca_key_entry(ROOT) not in vault.entries()
    assert ws.record(ROOT).key_protection == KeyProtection.OFFLINE


def test_doctor_flags_missing_vault(ws: Workspace) -> None:
    create_workspace_vault(ws, VAULT_BYTES)
    (vault_path(ws.root) / VAULT_HEADER_FILE).unlink()

    assert any("vault that does not exist" in p for p in doctor(ws).problems)

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest

from oyster_pki.domain.constants import (
    DB_FILE,
    DEFAULT_VAULT,
    ENV_VAULT_PASSPHRASE,
    VAULT_SLOT,
    KeyProtection,
    Profile,
    VaultEntryKind,
)
from oyster_pki.domain.errors import InputError, NotFoundError, PolicyError, WrongPassphraseError
from oyster_pki.domain.vault_names import (
    check_vault_name,
    is_vault_slot,
    vault_label,
    vault_of_slot,
    vault_slot,
)
from oyster_pki.features.ca.bootstrap import add_hierarchy
from oyster_pki.features.inventory.db import SCHEMA_VERSION, Database
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import unlock_ca
from oyster_pki.features.lifecycle.doctor import doctor
from oyster_pki.features.lifecycle.renew import renew
from oyster_pki.features.session.provider import SessionPassphrases
from oyster_pki.features.session.unlock import lock
from oyster_pki.features.vault.ca_keys import (
    ca_key_entry,
    create_workspace_vault,
    open_key_vault,
    seal_ca,
    unseal_ca,
)
from oyster_pki.features.vault.registry import (
    create_vault,
    destroy_vault,
    open_vault_named,
    vault_dir,
    vault_info,
    vault_names,
)
from tests.conftest import PASS_BYTES, VAULT_BYTES, make_ws

LAB_BYTES = b"lab vault passphrase only"
ROOT = "acme-root-ca"
LAB_ROOT = "lab-root-ca"


class MapProvider:
    def __init__(self, secrets: dict[str, bytes]) -> None:
        self.secrets = secrets
        self.calls: list[str] = []

    def passphrase(self, slug: str, label: str, check: Callable[[bytes], bool]) -> bytes:
        self.calls.append(slug)
        value = self.secrets.get(slug, PASS_BYTES)
        if not check(value):
            raise WrongPassphraseError(f"wrong for {slug}")
        return value


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    workspace = make_ws(tmp_path / "ws")
    create_workspace_vault(workspace, VAULT_BYTES, seal=False)
    create_vault(workspace.root, "lab", LAB_BYTES)
    return workspace


@pytest.fixture
def keys() -> MapProvider:
    return MapProvider({VAULT_SLOT: VAULT_BYTES, vault_slot("lab"): LAB_BYTES})


def test_vault_names_validate_and_map_to_slots() -> None:
    assert check_vault_name("passwords-2") == "passwords-2"
    for bad in ("", "Bad", "-x", "x-", "a/b", "a" * 40, "with space"):
        with pytest.raises(InputError):
            check_vault_name(bad)
    assert vault_slot(DEFAULT_VAULT) == VAULT_SLOT
    assert vault_slot("lab") == ":vault:lab"
    assert is_vault_slot(":vault:lab") and is_vault_slot(VAULT_SLOT)
    assert not is_vault_slot("acme-root-ca")
    assert vault_of_slot(":vault:lab") == "lab" and vault_of_slot(VAULT_SLOT) == DEFAULT_VAULT
    assert "lab" in vault_label("lab") and vault_label(DEFAULT_VAULT) == "vault passphrase"


def test_registry_lists_and_isolates_vaults(ws: Workspace, keys: MapProvider) -> None:
    assert vault_names(ws.root) == [DEFAULT_VAULT, "lab"]
    assert vault_dir(ws.root, "lab") == ws.root / "vaults" / "lab"
    lab = open_vault_named(ws.root, "lab", keys)
    lab.put("note", b"lab only", VaultEntryKind.SECRET)

    default = open_vault_named(ws.root, DEFAULT_VAULT, keys)
    assert "note" not in default.entries()
    assert lab.header.vault_id != default.header.vault_id
    assert vault_info(ws.root, "lab").policy.threshold == 0
    with pytest.raises(WrongPassphraseError):
        open_vault_named(ws.root, "lab", MapProvider({vault_slot("lab"): VAULT_BYTES}))
    with pytest.raises(NotFoundError):
        open_vault_named(ws.root, "missing", keys)


def test_roots_sealed_into_different_vaults(ws: Workspace, keys: MapProvider) -> None:
    add_hierarchy(ws, "Lab", Profile.CLASSICAL, PASS_BYTES, ())
    seal_ca(ws, open_vault_named(ws.root, DEFAULT_VAULT, keys), ROOT)
    seal_ca(ws, open_vault_named(ws.root, "lab", keys), LAB_ROOT)

    assert ws.db.key_vault(ROOT) == DEFAULT_VAULT
    assert ws.db.key_vault(LAB_ROOT) == "lab"
    assert open_key_vault(ws, LAB_ROOT, keys).name == "lab"
    keys.calls.clear()
    assert unlock_ca(ws, LAB_ROOT, keys).key is not None
    assert vault_slot("lab") in keys.calls and VAULT_SLOT not in keys.calls
    assert doctor(ws, False).problems == []


def test_unseal_needs_the_vault_that_holds_the_key(ws: Workspace, keys: MapProvider) -> None:
    seal_ca(ws, open_vault_named(ws.root, "lab", keys), ROOT)
    with pytest.raises(PolicyError, match="lab"):
        unseal_ca(ws, open_vault_named(ws.root, DEFAULT_VAULT, keys), ROOT)

    unseal_ca(ws, open_vault_named(ws.root, "lab", keys), ROOT)
    assert ws.record(ROOT).key_protection == KeyProtection.OWN
    assert ws.db.key_vault(ROOT) == DEFAULT_VAULT


def test_renew_rotates_the_key_inside_its_own_vault(ws: Workspace, keys: MapProvider) -> None:
    seal_ca(ws, open_vault_named(ws.root, "lab", keys), ROOT)
    old_serial = ws.record(ROOT).serial

    renew(ws, ROOT, keys, rekey=True)

    names = open_vault_named(ws.root, "lab", keys).entries()
    assert ca_key_entry(ROOT) in names
    assert f"{ca_key_entry(ROOT)}@{old_serial}" in names
    assert ca_key_entry(ROOT) not in open_vault_named(ws.root, DEFAULT_VAULT, keys).entries()


def test_destroy_refuses_live_ca_keys_then_shreds(ws: Workspace, keys: MapProvider) -> None:
    lab = open_vault_named(ws.root, "lab", keys)
    seal_ca(ws, lab, ROOT)
    with pytest.raises(PolicyError, match=ROOT):
        destroy_vault(lab)

    unseal_ca(ws, lab, ROOT)
    destroy_vault(lab)
    assert not vault_dir(ws.root, "lab").exists()
    assert vault_names(ws.root) == [DEFAULT_VAULT]


def test_doctor_reports_a_missing_named_vault(ws: Workspace, keys: MapProvider) -> None:
    seal_ca(ws, open_vault_named(ws.root, "lab", keys), ROOT)
    for item in sorted(vault_dir(ws.root, "lab").rglob("*"), reverse=True):
        item.rmdir() if item.is_dir() else item.unlink()
    vault_dir(ws.root, "lab").rmdir()

    assert any("does not exist" in p for p in doctor(ws, False).problems)


def test_v1_database_migrates_to_current(tmp_path: Path) -> None:
    path = tmp_path / DB_FILE
    Database(path).close()
    conn = sqlite3.connect(path)
    with conn:
        conn.execute("DROP TABLE vault_keys")
        conn.execute("UPDATE schema_version SET version = 1")
    conn.close()

    db = Database(path)
    assert db.schema_version == SCHEMA_VERSION == 3
    assert db.key_vault("anything") == DEFAULT_VAULT
    db.set_key_vault("anything", "lab")
    assert db.key_vault("anything") == "lab"
    db.set_key_vault("anything", None)
    assert db.key_vault("anything") == DEFAULT_VAULT
    db.close()


def test_env_passphrase_reaches_named_vault_slots(
    ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_VAULT_PASSPHRASE, LAB_BYTES.decode())
    vault = open_vault_named(ws.root, "lab", SessionPassphrases(None, None))
    assert vault.name == "lab" and vault.slot == ":vault:lab"


def test_lock_forgets_every_vault_slot(ws: Workspace) -> None:
    removed: list[str] = []

    class Ring:
        def remove(self, slot: str) -> bool:
            removed.append(slot)
            return slot.startswith(VAULT_SLOT)

    locked = lock(ws, Ring())  # type: ignore[arg-type]
    assert set(locked) == {VAULT_SLOT, ":vault:lab"}
    assert {r.slug for r in ws.cas()} <= set(removed)

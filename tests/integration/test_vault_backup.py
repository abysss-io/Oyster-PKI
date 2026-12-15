from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from oyster_pki.domain.constants import DEFAULT_VAULT, VAULT_DIR, VAULTS_DIR
from oyster_pki.domain.errors import AlreadyExistsError, InputError, NotFoundError
from oyster_pki.domain.vault_backup import BACKUP_MANIFEST, check_member, vault_member
from oyster_pki.features.vault.backup import backup_vault, read_backup, restore_vault
from oyster_pki.features.vault.container import Vault
from oyster_pki.features.vault.files import extract, put_secret
from tests.conftest import VAULT_BYTES, assert_mode, posix_only

SECRET = "ci deploy token"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    workspace = tmp_path / "ws"
    vault = Vault.create(workspace / VAULT_DIR, VAULT_BYTES)
    put_secret(vault, "ci/token", SECRET)
    return workspace


def _members(path: Path) -> dict[str, bytes]:
    with tarfile.open(path) as archive:
        return {m.name: archive.extractfile(m).read() for m in archive if m.isfile()}  # type: ignore[union-attr]


def _write(path: Path, members: dict[str, bytes], link: str | None = None) -> Path:
    with tarfile.open(path, "w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            archive.addfile(info)
    return path


def test_backup_restores_as_new_vault_that_opens_with_the_same_passphrase(
    root: Path, tmp_path: Path
) -> None:
    info = backup_vault(root, DEFAULT_VAULT, tmp_path)
    restore_vault(root, info.path, "copy")

    copy = Vault.unlock(root / VAULTS_DIR / "copy", VAULT_BYTES, "copy")
    out = extract(copy, "ci/token", tmp_path / "token.txt", overwrite=False)
    assert out.read_text(encoding="utf-8") == SECRET
    assert copy.check() == []
    assert (
        info.manifest.vault == DEFAULT_VAULT
        and len(info.manifest.files) == len(_members(info.path)) - 1
    )


@posix_only
def test_backup_file_is_owner_only_and_holds_no_plaintext(root: Path, tmp_path: Path) -> None:
    info = backup_vault(root, DEFAULT_VAULT, tmp_path / "vault.tar")

    assert_mode(info.path, 0o600)
    assert SECRET.encode() not in info.path.read_bytes()
    assert ".lock" not in _members(info.path)


def test_restore_never_replaces_an_existing_vault(root: Path, tmp_path: Path) -> None:
    info = backup_vault(root, DEFAULT_VAULT, tmp_path)
    with pytest.raises(AlreadyExistsError):
        restore_vault(root, info.path)


def test_backup_refuses_an_existing_file_a_wrong_suffix_and_a_missing_vault(
    root: Path, tmp_path: Path
) -> None:
    target = tmp_path / "v.tar"
    backup_vault(root, DEFAULT_VAULT, target)
    with pytest.raises(AlreadyExistsError):
        backup_vault(root, DEFAULT_VAULT, target)
    with pytest.raises(InputError):
        backup_vault(root, DEFAULT_VAULT, tmp_path / "v.zip")
    with pytest.raises(NotFoundError):
        backup_vault(root, "missing", tmp_path)


def test_tampered_member_is_detected_and_nothing_is_restored(root: Path, tmp_path: Path) -> None:
    members = _members(backup_vault(root, DEFAULT_VAULT, tmp_path).path)
    members["index.bin"] = members["index.bin"][:-1] + b"\x00"
    bad = _write(tmp_path / "bad.tar", members)

    with pytest.raises(InputError, match="damaged"):
        read_backup(bad)
    with pytest.raises(InputError):
        restore_vault(root, bad, "copy")
    assert not (root / VAULTS_DIR / "copy").exists()


@pytest.mark.parametrize("name", ["../evil.bin", "/etc/cron.d/x", "objects/../../x.bin", "notes"])
def test_paths_outside_the_vault_layout_are_refused(root: Path, tmp_path: Path, name: str) -> None:
    members = _members(backup_vault(root, DEFAULT_VAULT, tmp_path).path)
    members[name] = b"x"

    with pytest.raises(InputError, match="unexpected"):
        restore_vault(root, _write(tmp_path / "evil.tar", members), "copy")
    assert not (tmp_path / "evil.bin").exists()


def test_links_missing_manifest_and_mismatched_lists_are_refused(
    root: Path, tmp_path: Path
) -> None:
    members = _members(backup_vault(root, DEFAULT_VAULT, tmp_path).path)
    linked = {k: v for k, v in members.items() if k != "journal.bin"}
    with pytest.raises(InputError, match="plain file"):
        read_backup(_write(tmp_path / "link.tar", linked, link="journal.bin"))
    manifest = json.loads(members.pop(BACKUP_MANIFEST))
    with pytest.raises(InputError, match="manifest"):
        read_backup(_write(tmp_path / "none.tar", members))
    members.pop("journal.bin")
    members[BACKUP_MANIFEST] = json.dumps(manifest).encode()
    with pytest.raises(InputError, match="do not match"):
        read_backup(_write(tmp_path / "short.tar", members))


def test_not_a_tar_file(tmp_path: Path) -> None:
    junk = tmp_path / "junk.tar"
    junk.write_bytes(b"not an archive")
    with pytest.raises(InputError):
        read_backup(junk)


def test_member_names_follow_the_vault_layout() -> None:
    assert vault_member("vault.json") and vault_member("objects/" + "a" * 32 + ".bin")
    assert not vault_member(".lock") and not vault_member("objects/x.bin")
    with pytest.raises(InputError):
        check_member("../vault.json")

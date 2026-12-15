from __future__ import annotations

import hashlib
import io
import os
import tarfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from oyster_pki.domain.constants import SECRET_FILE_MODE, VAULT_LOCK_FILE
from oyster_pki.domain.errors import AlreadyExistsError, InputError, NotFoundError
from oyster_pki.domain.vault_backup import (
    BACKUP_FORMAT,
    BACKUP_MANIFEST,
    BACKUP_MAX_MANIFEST_BYTES,
    BACKUP_MAX_MEMBER_BYTES,
    BACKUP_MAX_MEMBERS,
    BACKUP_STAMP,
    BACKUP_SUFFIX,
    BACKUP_VERSION,
    BackupManifest,
    backup_file_name,
    check_member,
    vault_member,
)
from oyster_pki.domain.vault_names import check_vault_name
from oyster_pki.features.inventory.db import now_iso
from oyster_pki.features.inventory.filelock import OPEN_FLAGS, exclusive
from oyster_pki.features.inventory.store import ensure_dir, write_atomic
from oyster_pki.features.vault.container import Vault
from oyster_pki.features.vault.registry import vault_dir

_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class BackupInfo:
    path: Path
    manifest: BackupManifest

    @property
    def size(self) -> int:
        return self.path.stat().st_size


def _members(folder: Path) -> list[str]:
    found = (p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())
    return sorted(name for name in found if vault_member(name))


def _target(dest: Path, vault: str) -> Path:
    if dest.is_dir():
        stamp = datetime.now(timezone.utc).strftime(BACKUP_STAMP)
        return dest / backup_file_name(vault, stamp)
    if dest.suffix != BACKUP_SUFFIX:
        raise InputError(f"Back up to a folder or a {BACKUP_SUFFIX} file")
    return dest


def _add(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), SECRET_FILE_MODE, 0
    archive.addfile(info, io.BytesIO(data))


def _write_archive(handle: io.BufferedWriter, folder: Path, vault: str) -> None:
    manifest_of: dict[str, str] = {}
    with tarfile.open(fileobj=handle, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in _members(folder):
            data = (folder / name).read_bytes()
            manifest_of[name] = hashlib.sha256(data).hexdigest()
            _add(archive, name, data)
        _add(archive, BACKUP_MANIFEST, _manifest_bytes(folder, vault, manifest_of))


def _manifest_bytes(folder: Path, vault: str, files: dict[str, str]) -> bytes:
    header = Vault.read_header(folder)
    manifest = BackupManifest(
        format=BACKUP_FORMAT,
        version=BACKUP_VERSION,
        vault=vault,
        vault_id=header.vault_id,
        created_at=now_iso(),
        files=dict(files),
    )
    return manifest.model_dump_json(indent=2).encode()


def backup_vault(root: Path, name: str, dest: Path) -> BackupInfo:
    """Copy the vault as it is on disk (still encrypted) into one 0600 tar file."""
    folder = vault_dir(root, name)
    if not Vault.exists(folder):
        raise NotFoundError(f"No vault named {name!r}")
    target = _target(dest.expanduser(), name)
    fd = _create(target)
    try:
        with os.fdopen(fd, "wb") as handle, exclusive(folder / VAULT_LOCK_FILE, SECRET_FILE_MODE):
            _write_archive(handle, folder, name)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return read_backup(target)


def _create(target: Path) -> int:
    try:
        return os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | OPEN_FLAGS, SECRET_FILE_MODE)
    except FileExistsError as exc:
        raise AlreadyExistsError(f"{target} already exists") from exc
    except OSError as exc:
        raise InputError(f"Cannot write {target}: {exc}") from exc


def _read_member(archive: tarfile.TarFile, member: tarfile.TarInfo, limit: int) -> bytes:
    if not member.isfile() or member.size > limit:
        raise InputError(f"The backup entry {member.name!r} is not a plain file or is too large")
    stream = archive.extractfile(member)
    if stream is None:
        raise InputError(f"Cannot read {member.name!r} from the backup")
    return stream.read(limit + 1)


def _load(path: Path) -> tuple[BackupManifest, dict[str, bytes]]:
    """Reads members into memory and checks them; nothing is ever extracted by tarfile."""
    try:
        with tarfile.open(path, mode="r:") as archive:
            return _collect(archive)
    except (tarfile.TarError, OSError) as exc:
        raise InputError(f"{path} is not a readable vault backup: {exc}") from exc


def _collect(archive: tarfile.TarFile) -> tuple[BackupManifest, dict[str, bytes]]:
    manifest: BackupManifest | None = None
    files: dict[str, bytes] = {}
    for count, member in enumerate(archive):
        if count > BACKUP_MAX_MEMBERS:
            raise InputError("The backup holds more files than a vault can")
        if member.name == BACKUP_MANIFEST:
            if manifest is not None:
                raise InputError("The backup has two manifests")
            manifest = _manifest(_read_member(archive, member, BACKUP_MAX_MANIFEST_BYTES))
            continue
        name = check_member(member.name)
        if name in files:
            raise InputError(f"The backup lists {name!r} twice")
        files[name] = _read_member(archive, member, BACKUP_MAX_MEMBER_BYTES)
    if manifest is None:
        raise InputError("The backup has no manifest; it was not made by Oyster")
    _verify(manifest, files)
    return manifest, files


def _manifest(data: bytes) -> BackupManifest:
    try:
        return BackupManifest.model_validate_json(data)
    except ValidationError as exc:
        raise InputError(f"The backup manifest is invalid: {exc.error_count()} problem(s)") from exc


def _verify(manifest: BackupManifest, files: dict[str, bytes]) -> None:
    if set(manifest.files) != set(files):
        raise InputError("The backup's files do not match its manifest")
    for name, data in files.items():
        if hashlib.sha256(data).hexdigest() != manifest.files[name]:
            raise InputError(f"{name} in the backup is damaged (checksum mismatch)")


def read_backup(path: Path) -> BackupInfo:
    """Checks the archive layout and every checksum; needs no passphrase."""
    manifest, _ = _load(path.expanduser())
    return BackupInfo(path.expanduser(), manifest)


def restore_vault(root: Path, path: Path, name: str | None = None) -> BackupInfo:
    """Writes the encrypted files into a new vault folder; it never replaces an existing vault."""
    manifest, files = _load(path.expanduser())
    target = vault_dir(root, check_vault_name(name or manifest.vault))
    if target.exists() or target.is_symlink():
        raise AlreadyExistsError(f"A vault already exists at {target}; restore with --as NEW-NAME")
    try:
        for member, data in files.items():
            write_atomic(ensure_dir(target) / member, data, SECRET_FILE_MODE)
        Vault.read_header(target)
    except BaseException:
        _remove(target)
        raise
    return BackupInfo(path.expanduser(), manifest)


def _remove(folder: Path) -> None:
    for item in sorted(folder.rglob("*"), reverse=True):
        item.rmdir() if item.is_dir() else item.unlink()
    folder.rmdir()

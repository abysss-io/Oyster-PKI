from __future__ import annotations

import json
import os
import secrets
import shutil
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from oyster_pki.domain.constants import (
    ARCHIVE_DIR,
    CERT_FILE,
    CRL_DIR,
    DIR_MODE,
    EXPORTS_DIR,
    KEY_FILE,
    META_FILE,
    PUBLIC_FILE_MODE,
    ROLE_DIRS,
    SECRET_FILE_MODE,
    CertRole,
)
from oyster_pki.domain.errors import KeyUnavailableError, NotFoundError
from oyster_pki.domain.util import check_slug
from oyster_pki.features.inventory.filelock import OPEN_FLAGS

_TEMP_TOKEN_BYTES = 8


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
    os.chmod(path, DIR_MODE)
    return path


def write_file(path: Path, data: bytes, mode: int) -> Path:
    ensure_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | OPEN_FLAGS, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(path, mode)
    return path


def write_atomic(path: Path, data: bytes, mode: int) -> Path:
    ensure_dir(path.parent)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(_TEMP_TOKEN_BYTES)}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | OPEN_FLAGS, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return path


def shred(path: Path) -> None:
    """Overwrite then unlink. Best effort: SSDs and CoW filesystems may keep old blocks."""
    if path.is_symlink() or not path.is_file():
        path.unlink(missing_ok=True)
        return
    size = path.stat().st_size
    fd = os.open(path, os.O_WRONLY | OPEN_FLAGS)
    with os.fdopen(fd, "wb") as handle:
        handle.write(secrets.token_bytes(size))
        handle.flush()
        os.fsync(handle.fileno())
    path.unlink()


def write_secret(path: Path, data: bytes) -> Path:
    return write_file(path, data, SECRET_FILE_MODE)


def write_public(path: Path, data: bytes) -> Path:
    return write_file(path, data, PUBLIC_FILE_MODE)


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root

    def create_layout(self) -> None:
        ensure_dir(self.root)
        for sub in {*ROLE_DIRS.values(), CRL_DIR, EXPORTS_DIR, ARCHIVE_DIR}:
            ensure_dir(self.root / sub)

    def cert_dir(self, role: CertRole, slug: str) -> Path:
        return self.root / ROLE_DIRS[role] / check_slug(slug)

    def export_dir(self, slug: str) -> Path:
        return ensure_dir(self.root / EXPORTS_DIR / check_slug(slug))

    def crl_path(self, issuer_slug: str) -> Path:
        return self.root / CRL_DIR / f"{check_slug(issuer_slug)}.crl.pem"

    def save(
        self,
        role: CertRole,
        slug: str,
        cert: x509.Certificate,
        key_pem: bytes | None,
        meta: dict[str, object],
    ) -> Path:
        folder = ensure_dir(self.cert_dir(role, slug))
        write_public(folder / CERT_FILE, cert_pem(cert))
        if key_pem is not None:
            write_secret(folder / KEY_FILE, key_pem)
        write_public(folder / META_FILE, json.dumps(meta, indent=2, sort_keys=True).encode())
        return folder

    def load_cert(self, role: CertRole, slug: str) -> x509.Certificate:
        path = self.cert_dir(role, slug) / CERT_FILE
        if not path.is_file():
            raise NotFoundError(f"Certificate file missing for {slug!r}: {path}")
        return x509.load_pem_x509_certificate(path.read_bytes())

    def key_path(self, role: CertRole, slug: str) -> Path:
        return self.cert_dir(role, slug) / KEY_FILE

    def load_key_pem(self, role: CertRole, slug: str) -> bytes:
        path = self.key_path(role, slug)
        if not path.is_file():
            raise KeyUnavailableError(
                f"Private key for {slug!r} is not in the store (offline or external)"
            )
        return path.read_bytes()

    def load_meta(self, role: CertRole, slug: str) -> dict[str, object]:
        path = self.cert_dir(role, slug) / META_FILE
        loaded: dict[str, object] = (
            json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        )
        return loaded

    def archive(self, role: CertRole, slug: str, serial: str) -> Path:
        source = self.cert_dir(role, slug)
        target = ensure_dir(self.root / ARCHIVE_DIR / slug / serial)
        for name in (CERT_FILE, KEY_FILE, META_FILE):
            if (source / name).is_file():
                shutil.copy2(source / name, target / name)
        return target

    def folders(self) -> list[tuple[CertRole, str]]:
        found: list[tuple[CertRole, str]] = []
        seen: set[Path] = set()
        for role, sub in ROLE_DIRS.items():
            base = self.root / sub
            if base in seen or not base.is_dir():
                continue
            seen.add(base)
            found += [(role, p.name) for p in sorted(base.iterdir()) if (p / CERT_FILE).is_file()]
        return found
